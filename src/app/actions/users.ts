'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'
import { createAuditLog } from '@/lib/audit'
import { requireAuth, requireRole } from '@/lib/auth-guard'
import { createClient as createSupabaseClient } from '@supabase/supabase-js'

// Type definition for Profile
export type UserProfile = {
    id: string;
    role: string;
    name: string;
    phone: string | null;
    created_at: string;
    last_sign_in_at?: string;
    last_seen?: string;
    owner_id?: string | null;
    referral_code?: string | null;
}

/**
 * Role yang boleh DITETAPKAN lewat aplikasi (whitelist).
 * 'admin' dan 'owner' sengaja tidak ada: mencegah privilege escalation.
 */
const ASSIGNABLE_ROLES = ['staff', 'inactive']

/** Hanya akun dengan role ini yang boleh diubah atau dihapus lewat aplikasi. */
const MANAGEABLE_TARGET_ROLES = ['staff', 'inactive']

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function assertUuid(value: string, label: string) {
    if (typeof value !== 'string' || !UUID_REGEX.test(value)) {
        throw new Error(`${label} tidak valid.`)
    }
}

/**
 * ID pemilik peternakan (batas tenant).
 * owner/admin: ID sendiri. staff: ID owner-nya.
 */
export async function getEffectiveUserId(): Promise<string> {
    const ctx = await requireAuth()
    return ctx.effectiveUserId
}

export async function getOwnerReferralCode(): Promise<string | null> {
    try {
        const ctx = await requireAuth()
        const supabase = await createClient()

        const { data: profile } = await supabase
            .from('profiles')
            .select('referral_code')
            .eq('id', ctx.userId)
            .single()

        return profile?.referral_code || null
    } catch {
        return null
    }
}

export async function getAllProfiles(): Promise<UserProfile[]> {
    const ctx = await requireRole(['owner', 'admin'])
    const supabase = await createClient()

    let profiles: any[] = []

    if (ctx.role === 'owner') {
        // Owner hanya bisa melihat diri sendiri dan staff miliknya
        const { data: viewData, error: viewError } = await supabase
            .from('profiles_last_seen')
            .select('*')
            .or(`id.eq.${ctx.userId},owner_id.eq.${ctx.userId}`)
            .order('created_at', { ascending: false })

        if (!viewError && viewData) {
            profiles = viewData
        } else {
            const { data: tableData } = await supabase
                .from('profiles')
                .select('*')
                .or(`id.eq.${ctx.userId},owner_id.eq.${ctx.userId}`)
                .order('created_at', { ascending: false })
            profiles = tableData || []
        }
    } else {
        // Admin platform melihat semuanya
        const { data: viewData, error: viewError } = await supabase
            .from('profiles_last_seen')
            .select('*')
            .order('created_at', { ascending: false })

        if (!viewError && viewData) {
            profiles = viewData
        } else {
            const { data: tableData } = await supabase
                .from('profiles')
                .select('*')
                .order('created_at', { ascending: false })
            profiles = tableData || []
        }
    }

    return profiles
}

export async function updateUserRole(targetUserId: string, newRole: string) {
    const ctx = await requireRole(['owner', 'admin'])
    const supabase = await createClient()

    assertUuid(targetUserId, 'ID pengguna')

    // Whitelist role: tidak boleh menetapkan admin/owner lewat aplikasi
    if (!ASSIGNABLE_ROLES.includes(newRole)) {
        throw new Error("Role tidak valid. Role yang dapat ditetapkan hanya 'staff' atau 'inactive'.")
    }

    if (targetUserId === ctx.userId) {
        throw new Error('Anda tidak dapat mengubah role Anda sendiri.')
    }

    // Ambil data sebelum update untuk log audit
    const { data: oldProfile } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', targetUserId)
        .single()

    if (!oldProfile) {
        throw new Error('Pengguna tidak ditemukan.')
    }

    // Hanya akun staf yang boleh diubah perannya (owner/admin tidak dapat diubah dari sini)
    if (!MANAGEABLE_TARGET_ROLES.includes(oldProfile.role)) {
        throw new Error('Hanya akun staf yang dapat diubah perannya.')
    }

    // Owner hanya boleh mengelola staf miliknya sendiri
    if (ctx.role === 'owner' && oldProfile.owner_id !== ctx.userId) {
        throw new Error('Anda hanya dapat mengelola staf peternakan Anda sendiri.')
    }

    let updateQuery = supabase
        .from('profiles')
        .update({ role: newRole })
        .eq('id', targetUserId)

    // Defense in depth: batasi juga di level query
    if (ctx.role === 'owner') {
        updateQuery = updateQuery.eq('owner_id', ctx.userId)
    }

    const { data: updatedProfile, error } = await updateQuery.select().single()

    if (error || !updatedProfile) {
        console.error('Gagal mengubah role:', error)
        throw new Error('Gagal mengubah role pegawai. Pastikan Anda punya izin.')
    }

    await createAuditLog(
        'UPDATE',
        'profiles',
        `Mengubah role dari ${oldProfile.role} menjadi ${newRole} untuk user ${oldProfile.name}`,
        targetUserId,
        oldProfile,
        updatedProfile
    )

    revalidatePath('/settings/users')
    revalidatePath('/dashboard')
}

export async function deleteUserProfile(targetUserId: string) {
    const ctx = await requireRole(['owner', 'admin'])
    const supabase = await createClient()

    assertUuid(targetUserId, 'ID pengguna')

    if (targetUserId === ctx.userId) {
        throw new Error('Anda tidak dapat menghapus akun Anda sendiri.')
    }

    // Ambil data sebelum delete untuk log audit
    const { data: oldProfile } = await supabase
        .from('profiles')
        .select('*')
        .eq('id', targetUserId)
        .single()

    if (!oldProfile) {
        throw new Error('Pengguna tidak ditemukan.')
    }

    // Akun owner/admin tidak boleh dihapus lewat aplikasi
    if (!MANAGEABLE_TARGET_ROLES.includes(oldProfile.role)) {
        throw new Error('Hanya akun staf yang dapat dihapus.')
    }

    // Owner hanya boleh menghapus staf miliknya sendiri.
    // Profil tanpa owner (orphan) TIDAK lagi boleh dihapus owner: hanya admin.
    if (ctx.role === 'owner' && oldProfile.owner_id !== ctx.userId) {
        throw new Error('Anda hanya dapat menghapus staf peternakan Anda sendiri.')
    }

    let deleteQuery = supabase
        .from('profiles')
        .delete()
        .eq('id', targetUserId)

    // Defense in depth: batasi juga di level query
    if (ctx.role === 'owner') {
        deleteQuery = deleteQuery.eq('owner_id', ctx.userId)
    }

    const { error } = await deleteQuery

    if (error) {
        console.error('Gagal menghapus pegawai:', error)
        throw new Error('Gagal menghapus pegawai dari sistem.')
    }

    await createAuditLog(
        'DELETE',
        'profiles',
        `Menghapus pegawai ${oldProfile.name} dari sistem`,
        targetUserId,
        oldProfile,
        null
    )

    revalidatePath('/settings/users')
    revalidatePath('/dashboard')
}

export async function createStaffAccount(
    name: string,
    email: string,
    phone: string | null,
    password: string
) {
    // Hanya owner yang punya peternakan; staf baru selalu menjadi milik owner pemanggil
    const ctx = await requireRole(['owner'])
    const supabase = await createClient()

    const cleanName = (name || '').trim()
    const cleanEmail = (email || '').trim().toLowerCase()

    if (!cleanName) {
        throw new Error('Nama staf wajib diisi.')
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        throw new Error('Format email tidak valid.')
    }
    if (!password || password.length < 6) {
        throw new Error('Kata sandi minimal 6 karakter.')
    }

    const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY
    if (!serviceRoleKey) {
        throw new Error('Server belum dikonfigurasi untuk membuat akun staf. Hubungi administrator.')
    }

    // Admin client (service role) hanya dipakai di sini, setelah requireRole(['owner']) lolos.
    const adminSupabase = createSupabaseClient(
        process.env.NEXT_PUBLIC_SUPABASE_URL!,
        serviceRoleKey
    )

    const { data, error: createError } = await adminSupabase.auth.admin.createUser({
        email: cleanEmail,
        password,
        email_confirm: true,
        user_metadata: {
            full_name: cleanName,
            role: 'staff_direct',
            owner_id: ctx.userId
        }
    })

    if (createError || !data?.user) {
        const msg = createError?.message || 'Gagal membuat akun staf.'
        if (msg.includes('already been registered') || msg.includes('already exists')) {
            throw new Error('Email sudah terdaftar. Gunakan email lain.')
        }
        console.error('Gagal membuat akun staf:', createError)
        throw new Error('Gagal membuat akun staf.')
    }

    // Update profil untuk nama lengkap dan nomor telepon
    const { error: profileError } = await supabase
        .from('profiles')
        .update({
            name: cleanName,
            phone: phone || null
        })
        .eq('id', data.user.id)

    if (profileError) {
        console.error('Gagal memperbarui info profil staf:', profileError)
    }

    await createAuditLog(
        'CREATE',
        'profiles',
        `Membuat akun staf baru: ${cleanName} (${cleanEmail})`,
        data.user.id,
        null,
        { id: data.user.id, name: cleanName, role: 'staff', owner_id: ctx.userId, phone }
    )

    revalidatePath('/settings/users')
    return { success: true }
}
