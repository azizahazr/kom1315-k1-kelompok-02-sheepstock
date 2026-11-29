/**
 * Seeds dummy demo accounts (Owner & Staff) and realistic encrypted/signed sample data
 * into Supabase so the live demo and evaluator login work immediately.
 * Usage: `npx tsx scripts/seed-demo.mts`
 */

import "dotenv/config";
import { createClient } from "@supabase/supabase-js";
import { encryptField, hashSecret, sha256, signPayload } from "../src/lib/crypto";
import { buildAuditHashInput } from "../src/lib/audit";

const SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL!;
const SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY!;

if (!SUPABASE_URL || !SERVICE_ROLE_KEY) {
  throw new Error("NEXT_PUBLIC_SUPABASE_URL dan SUPABASE_SERVICE_ROLE_KEY wajib ada di .env");
}

const admin = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const OWNER_EMAIL = "owner.demo@sheepstock.cloud";
const OWNER_PASS = "OwnerDemo2026";
const STAFF_EMAIL = "staff.demo@sheepstock.cloud";
const STAFF_PASS = "StaffDemo2026";

async function ensureUser(
  email: string,
  password: string,
  metadata: Record<string, unknown>
): Promise<string> {
  const { data: listData } = await admin.auth.admin.listUsers({ perPage: 200 });
  const existing = listData?.users?.find((u) => u.email?.toLowerCase() === email.toLowerCase());
  if (existing) {
    await admin.auth.admin.updateUserById(existing.id, {
      password,
      email_confirm: true,
      user_metadata: metadata,
    });
    return existing.id;
  }

  const { data, error } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: metadata,
  });
  if (error || !data?.user) {
    throw new Error(`Gagal membuat user ${email}: ${error?.message}`);
  }
  return data.user.id;
}

async function main() {
  const ownerId = await ensureUser(OWNER_EMAIL, OWNER_PASS, {
    full_name: "Budi Peternak (Demo Owner)",
    role: "owner",
  });

  const ownerPin = hashSecret("123456");
  const { error: ownerProfErr } = await admin
    .from("profiles")
    .update({
      role: "owner",
      name: "Budi Peternak (Demo Owner)",
      phone: encryptField("081299001122", "profiles:phone"),
      phone_encrypted: true,
      security_pin_hash: ownerPin.hash,
      security_pin_salt: ownerPin.salt,
    })
    .eq("id", ownerId);
  if (ownerProfErr) throw ownerProfErr;

  const staffId = await ensureUser(STAFF_EMAIL, STAFF_PASS, {
    full_name: "Siti Kandang (Demo Staff)",
    role: "staff_direct",
    owner_id: ownerId,
  });

  const { error: staffProfErr } = await admin
    .from("profiles")
    .update({
      role: "staff",
      name: "Siti Kandang (Demo Staff)",
      owner_id: ownerId,
      phone: encryptField("081344556677", "profiles:phone"),
      phone_encrypted: true,
    })
    .eq("id", staffId);
  if (staffProfErr) throw staffProfErr;

  // Skip data seeding if demo cages already exist for this owner
  const { count: existingCages } = await admin
    .from("cages")
    .select("*", { count: "exact", head: true })
    .eq("user_id", ownerId);

  if (!existingCages || existingCages === 0) {
    const { data: cages, error: cageErr } = await admin
      .from("cages")
      .insert([
        { name: "Kandang Garut A", capacity: 20, current_occupancy: 2, status: "optimal", temperature: 29.5, user_id: ownerId },
        { name: "Kandang Karantina B", capacity: 10, current_occupancy: 1, status: "optimal", temperature: 28.8, user_id: ownerId },
      ])
      .select();
    if (cageErr || !cages) throw cageErr;

    const cageA = cages[0].id;
    const cageB = cages[1].id;

    const { data: items, error: invErr } = await admin
      .from("inventory_items")
      .insert([
        { name: "Rumput Odot Fermentasi", type: "pakan", unit: "kg", current_stock: 250, min_stock_alert: 50, user_id: ownerId },
        { name: "Vitamin B-Kompleks", type: "obat", unit: "liter", current_stock: 8, min_stock_alert: 2, user_id: ownerId },
      ])
      .select();
    if (invErr || !items) throw invErr;

    const medId = items[1].id;

    const { data: animals, error: lsErr } = await admin
      .from("livestocks")
      .insert([
        { qr_code: "SHP-DEMO-001", type: "domba", gender: "male", age_months: 14, initial_weight: 28, current_weight: 38.5, cage_id: cageA, status: "healthy", user_id: ownerId },
        { qr_code: "SHP-DEMO-002", type: "domba", gender: "female", age_months: 12, initial_weight: 24, current_weight: 31.0, cage_id: cageA, status: "healthy", user_id: ownerId },
        { qr_code: "SHP-DEMO-003", type: "kambing", gender: "male", age_months: 10, initial_weight: 20, current_weight: 25.5, cage_id: cageB, status: "sick", user_id: ownerId },
        { qr_code: "SHP-DEMO-004", type: "domba", gender: "male", age_months: 18, initial_weight: 30, current_weight: 42.0, cage_id: cageA, status: "sold", user_id: ownerId },
      ])
      .select();
    if (lsErr || !animals) throw lsErr;

    const lsSick = animals.find((a) => a.qr_code === "SHP-DEMO-003")!;
    const lsSold = animals.find((a) => a.qr_code === "SHP-DEMO-004")!;

    await admin.from("weighing_records").insert(
      animals.map((a) => ({
        livestock_id: a.id,
        weight: a.current_weight,
        scanned_by: ownerId,
        user_id: ownerId,
      }))
    );

    // Encrypted health record (AES-256-GCM)
    const { error: hrErr } = await admin.from("health_records").insert({
      livestock_id: lsSick.id,
      illness_description: encryptField("Infeksi saluran pernapasan ringan dan demam", "health_records:illness_description"),
      treatment: encryptField("Pemberian Vitamin B-Kompleks 5ml dan karantina 7 hari", "health_records:treatment"),
      item_used_id: medId,
      medicine_qty: 0.05,
      status: "karantina",
      recorded_by: staffId,
      user_id: ownerId,
      is_encrypted: true,
    });
    if (hrErr) throw hrErr;

    // Encrypted + RSA-PSS signed harvest transaction
    const harvestDateIso = new Date().toISOString();
    const customerPlain = "CV Mitra Agro Nusantara";
    const signingPayload = {
      livestock_id: lsSold.id,
      customer_name: customerPlain,
      selling_price: 3850000,
      live_weight: 42,
      carcass_weight: null,
      harvest_type: "jual_hidup",
      harvest_date: harvestDateIso,
      signed_by: ownerId,
    };
    const { signature, payloadHash } = signPayload(signingPayload);

    const { error: hvErr } = await admin.from("harvest_records").insert({
      livestock_id: lsSold.id,
      live_weight: 42,
      carcass_weight: null,
      harvest_date: harvestDateIso,
      customer_name: encryptField(customerPlain, "harvest_records:customer_name"),
      selling_price: 3850000,
      status: "completed",
      harvest_type: "jual_hidup",
      user_id: ownerId,
      is_encrypted: true,
      digital_signature: signature,
      signature_payload_hash: payloadHash,
      signed_by: ownerId,
      signed_at: harvestDateIso,
    });
    if (hvErr) throw hvErr;

    // Seed 3 hash-chained & signed audit logs (GENESIS -> #2 -> #3)
    const logSpecs = [
      { action: "LOGIN", entity_type: "auth", entity_id: ownerId, user_id: ownerId, desc: `Login berhasil untuk akun ${OWNER_EMAIL}`, offsetMs: -120000 },
      { action: "CREATE", entity_type: "livestock", entity_id: lsSold.id, user_id: ownerId, desc: "Menambahkan domba baru dengan QR: SHP-DEMO-004", offsetMs: -60000 },
      { action: "CREATE", entity_type: "harvest", entity_id: lsSold.id, user_id: ownerId, desc: `Memproses jual_hidup untuk 1 ekor ternak kepada pembeli: ${customerPlain}`, offsetMs: 0 },
    ];

    let prevHash = "GENESIS";
    for (const spec of logSpecs) {
      const createdAt = new Date(Date.now() + spec.offsetMs).toISOString();
      const currentHash = sha256(
        buildAuditHashInput({
          prev_hash: prevHash,
          tenant_id: ownerId,
          user_id: spec.user_id,
          action: spec.action,
          entity_type: spec.entity_type,
          entity_id: spec.entity_id,
          description: spec.desc,
          created_at: createdAt,
        })
      );
      const { signature: logSig } = signPayload({
        prev_hash: prevHash,
        current_hash: currentHash,
        tenant_id: ownerId,
        user_id: spec.user_id,
        action: spec.action,
        entity_type: spec.entity_type,
        created_at: createdAt,
      });

      const { error: alErr } = await admin.from("audit_logs").insert({
        user_id: spec.user_id,
        tenant_id: ownerId,
        action: spec.action,
        entity_type: spec.entity_type,
        entity_id: spec.entity_id,
        description: spec.desc,
        created_at: createdAt,
        prev_hash: prevHash,
        current_hash: currentHash,
        log_signature: logSig,
      });
      if (alErr) throw alErr;
      prevHash = currentHash;
    }
  }

  console.log("DEMO ACCOUNTS & SEED DATA READY!");
  console.log(`  Owner : ${OWNER_EMAIL} / ${OWNER_PASS} (Security PIN: 123456)`);
  console.log(`  Staff : ${STAFF_EMAIL} / ${STAFF_PASS}`);
}

main().catch((err) => {
  console.error("Seed demo gagal:", err);
  process.exit(1);
});
