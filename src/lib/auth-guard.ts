import { createClient } from '@/lib/supabase/server'

/**
 * Role yang dikenali aplikasi.
 * Role lain (termasuk 'inactive') sengaja TIDAK ada di sini,
 * sehingga otomatis ditolak (fail closed).
 */
export type AppRole = 'owner' | 'admin' | 'staff'

export type AuthContext = {
    /** ID pengguna yang sedang login */
    userId: string
    /** Role pengguna, dibaca dari tabel profiles di server */
    role: AppRole
    /** owner_id dari profil (hanya terisi untuk staff) */
    ownerId: string | null
    /**
     * ID pemilik peternakan = batas tenant.
     * owner/admin: ID sendiri. staff: ID owner yang menaunginya.
     */
    effectiveUserId: string
}

const VALID_ROLES: AppRole[] = ['owner', 'admin', 'staff']

/**
 * Memastikan pengguna sudah login, profil ada, dan role valid.
 * Role selalu dibaca dari database di server, tidak pernah dari input pengguna.
 */
export async function requireAuth(): Promise<AuthContext> {
    const supabase = await createClient()

    const { data: { user }, error: userError } = await supabase.auth.getUser()
    if (userError || !user) {
        throw new Error('Akses ditolak: silakan login terlebih dahulu.')
    }

    const { data: profile, error: profileError } = await supabase
        .from('profiles')
        .select('role, owner_id')
        .eq('id', user.id)
        .single()

    if (profileError || !profile) {
        throw new Error('Akses ditolak: profil pengguna tidak ditemukan.')
    }

    if (!VALID_ROLES.includes(profile.role as AppRole)) {
        throw new Error('Akses ditolak: akun tidak aktif atau role tidak dikenali.')
    }

    const role = profile.role as AppRole

    if (role === 'staff' && !profile.owner_id) {
        throw new Error('Akses ditolak: akun staf belum terhubung ke peternakan.')
    }

    return {
        userId: user.id,
        role,
        ownerId: profile.owner_id ?? null,
        effectiveUserId: role === 'staff' ? (profile.owner_id as string) : user.id,
    }
}

/**
 * Sama seperti requireAuth, ditambah memastikan role termasuk yang diizinkan.
 * Contoh: const ctx = await requireRole(['owner', 'admin'])
 */
export async function requireRole(allowedRoles: AppRole[]): Promise<AuthContext> {
    const ctx = await requireAuth()
    if (!allowedRoles.includes(ctx.role)) {
        throw new Error('Otorisasi ditolak: Anda tidak memiliki hak akses untuk aksi ini.')
    }
    return ctx
}
