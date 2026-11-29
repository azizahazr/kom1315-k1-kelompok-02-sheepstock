-- SheepStock PostgreSQL schema, triggers, RLS policies, and storage buckets.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Core tables

CREATE TABLE IF NOT EXISTS public.farms (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  name text NOT NULL,
  location text,
  owner_id uuid,
  created_at timestamp with time zone DEFAULT now(),
  updated_at timestamp with time zone DEFAULT now(),
  CONSTRAINT farms_pkey PRIMARY KEY (id),
  CONSTRAINT farms_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES auth.users(id) ON DELETE SET NULL
);

-- 1.2 Farm Members
CREATE TABLE IF NOT EXISTS public.farm_members (
  farm_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL CHECK (role = ANY (ARRAY['owner'::text, 'admin'::text, 'staff'::text])),
  created_at timestamp with time zone DEFAULT now(),
  CONSTRAINT farm_members_pkey PRIMARY KEY (farm_id, user_id),
  CONSTRAINT farm_members_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE CASCADE,
  CONSTRAINT farm_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid NOT NULL,
  role text NOT NULL DEFAULT 'owner' CHECK (role = ANY (ARRAY['owner'::text, 'admin'::text, 'staff'::text, 'inactive'::text])),
  name text NOT NULL,
  phone text,
  owner_id uuid,
  referral_code text UNIQUE,
  last_seen timestamp with time zone,
  phone_encrypted boolean NOT NULL DEFAULT false,
  security_pin_hash text,
  security_pin_salt text,
  created_at timestamp with time zone DEFAULT now(),
  CONSTRAINT profiles_pkey PRIMARY KEY (id),
  CONSTRAINT profiles_id_fkey FOREIGN KEY (id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT profiles_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES public.profiles(id) ON DELETE SET NULL
);

-- 1.4 Cages
CREATE TABLE IF NOT EXISTS public.cages (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  name text NOT NULL,
  capacity integer NOT NULL,
  current_occupancy integer DEFAULT 0,
  status text NOT NULL DEFAULT 'available' CHECK (status = ANY (ARRAY['optimal'::text, 'full'::text, 'available'::text, 'maintenance'::text])),
  temperature double precision,
  last_cleaned_at timestamp with time zone,
  created_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT cages_pkey PRIMARY KEY (id),
  CONSTRAINT cages_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT cages_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.5 Inventory Items
CREATE TABLE IF NOT EXISTS public.inventory_items (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  type text NOT NULL,
  name text NOT NULL,
  current_stock double precision NOT NULL DEFAULT 0,
  unit text NOT NULL CHECK (unit = ANY (ARRAY['kg'::text, 'liter'::text, 'pcs'::text])),
  min_stock_alert double precision NOT NULL DEFAULT 0,
  created_at timestamp with time zone DEFAULT now(),
  updated_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT inventory_items_pkey PRIMARY KEY (id),
  CONSTRAINT inventory_items_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT inventory_items_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.6 Inventory Transactions
CREATE TABLE IF NOT EXISTS public.inventory_transactions (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  item_id uuid NOT NULL,
  type text NOT NULL CHECK (type = ANY (ARRAY['in'::text, 'out'::text])),
  quantity double precision NOT NULL,
  remarks text,
  recorded_by uuid,
  recorded_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT inventory_transactions_pkey PRIMARY KEY (id),
  CONSTRAINT inventory_transactions_item_id_fkey FOREIGN KEY (item_id) REFERENCES public.inventory_items(id) ON DELETE CASCADE,
  CONSTRAINT inventory_transactions_recorded_by_fkey FOREIGN KEY (recorded_by) REFERENCES public.profiles(id) ON DELETE SET NULL,
  CONSTRAINT inventory_transactions_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT inventory_transactions_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.7 Livestocks
CREATE TABLE IF NOT EXISTS public.livestocks (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  qr_code text NOT NULL UNIQUE,
  type text NOT NULL CHECK (type = ANY (ARRAY['domba'::text, 'kambing'::text])),
  gender text NOT NULL CHECK (gender = ANY (ARRAY['male'::text, 'female'::text])),
  age_months integer NOT NULL,
  initial_weight double precision NOT NULL,
  current_weight double precision NOT NULL,
  cage_id uuid,
  status text NOT NULL DEFAULT 'healthy' CHECK (status = ANY (ARRAY['healthy'::text, 'sick'::text, 'sold'::text, 'dead'::text])),
  entry_date timestamp with time zone DEFAULT now(),
  created_at timestamp with time zone DEFAULT now(),
  updated_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT livestocks_pkey PRIMARY KEY (id),
  CONSTRAINT livestocks_cage_id_fkey FOREIGN KEY (cage_id) REFERENCES public.cages(id) ON DELETE SET NULL,
  CONSTRAINT livestocks_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT livestocks_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.8 Feeding Records
CREATE TABLE IF NOT EXISTS public.feeding_records (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  cage_id uuid NOT NULL,
  item_id uuid NOT NULL,
  quantity_given double precision NOT NULL,
  recorded_by uuid,
  recorded_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT feeding_records_pkey PRIMARY KEY (id),
  CONSTRAINT feeding_records_cage_id_fkey FOREIGN KEY (cage_id) REFERENCES public.cages(id) ON DELETE CASCADE,
  CONSTRAINT feeding_records_item_id_fkey FOREIGN KEY (item_id) REFERENCES public.inventory_items(id) ON DELETE CASCADE,
  CONSTRAINT feeding_records_recorded_by_fkey FOREIGN KEY (recorded_by) REFERENCES public.profiles(id) ON DELETE SET NULL,
  CONSTRAINT feeding_records_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT feeding_records_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.9 Health Records (ditambah flag enkripsi AES-256-GCM)
CREATE TABLE IF NOT EXISTS public.health_records (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  livestock_id uuid NOT NULL,
  illness_description text NOT NULL,
  treatment text NOT NULL,
  item_used_id uuid,
  medicine_qty double precision,
  status text,
  resolved_at timestamp with time zone,
  recorded_by uuid,
  date timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  is_encrypted boolean NOT NULL DEFAULT false,
  CONSTRAINT health_records_pkey PRIMARY KEY (id),
  CONSTRAINT health_records_livestock_id_fkey FOREIGN KEY (livestock_id) REFERENCES public.livestocks(id) ON DELETE CASCADE,
  CONSTRAINT health_records_item_used_id_fkey FOREIGN KEY (item_used_id) REFERENCES public.inventory_items(id) ON DELETE SET NULL,
  CONSTRAINT health_records_recorded_by_fkey FOREIGN KEY (recorded_by) REFERENCES public.profiles(id) ON DELETE SET NULL,
  CONSTRAINT health_records_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT health_records_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.10 Weighing Records
CREATE TABLE IF NOT EXISTS public.weighing_records (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  livestock_id uuid NOT NULL,
  weight double precision NOT NULL,
  scanned_by uuid,
  recorded_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  CONSTRAINT weighing_records_pkey PRIMARY KEY (id),
  CONSTRAINT weighing_records_livestock_id_fkey FOREIGN KEY (livestock_id) REFERENCES public.livestocks(id) ON DELETE CASCADE,
  CONSTRAINT weighing_records_scanned_by_fkey FOREIGN KEY (scanned_by) REFERENCES public.profiles(id) ON DELETE SET NULL,
  CONSTRAINT weighing_records_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT weighing_records_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL
);

-- 1.11 Harvest Records (ditambah enkripsi, Digital Signature, dan metadata watermark)
CREATE TABLE IF NOT EXISTS public.harvest_records (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  livestock_id uuid,
  live_weight double precision NOT NULL,
  carcass_weight double precision,
  harvest_date timestamp with time zone NOT NULL DEFAULT now(),
  customer_name text NOT NULL,
  selling_price numeric NOT NULL,
  status text NOT NULL DEFAULT 'completed' CHECK (status = ANY (ARRAY['pending'::text, 'completed'::text, 'cancelled'::text])),
  live_photo_url text,
  carcass_photo_url text,
  harvest_type text NOT NULL DEFAULT 'potong' CHECK (harvest_type = ANY (ARRAY['potong'::text, 'jual_hidup'::text])),
  created_at timestamp with time zone DEFAULT now(),
  user_id uuid,
  farm_id uuid,
  is_encrypted boolean NOT NULL DEFAULT false,
  digital_signature text,
  signature_payload_hash text,
  signed_by uuid,
  signed_at timestamp with time zone,
  watermark_metadata jsonb,
  CONSTRAINT harvest_records_pkey PRIMARY KEY (id),
  CONSTRAINT harvest_records_livestock_id_fkey FOREIGN KEY (livestock_id) REFERENCES public.livestocks(id) ON DELETE SET NULL,
  CONSTRAINT harvest_records_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id) ON DELETE CASCADE,
  CONSTRAINT harvest_records_farm_id_fkey FOREIGN KEY (farm_id) REFERENCES public.farms(id) ON DELETE SET NULL,
  CONSTRAINT harvest_records_signed_by_fkey FOREIGN KEY (signed_by) REFERENCES public.profiles(id) ON DELETE SET NULL
);

-- 1.12 Audit Logs (Hash-Chained Tamper-Evident Accounting)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  action text NOT NULL CHECK (action = ANY (ARRAY['CREATE'::text, 'UPDATE'::text, 'DELETE'::text, 'LOGIN'::text, 'LOGOUT'::text, 'OTHER'::text])),
  entity_type text NOT NULL,
  entity_id text,
  description text,
  user_id uuid,
  tenant_id uuid,
  old_data jsonb,
  new_data jsonb,
  prev_hash text,
  current_hash text,
  log_signature text,
  created_at timestamp with time zone DEFAULT now(),
  CONSTRAINT audit_logs_pkey PRIMARY KEY (id),
  CONSTRAINT audit_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.profiles(id) ON DELETE SET NULL
);

  -- Stores wrapped DEK metadata only; raw keys are never persisted in DB.
CREATE TABLE IF NOT EXISTS public.security_key_metadata (
  id uuid NOT NULL DEFAULT uuid_generate_v4(),
  key_id text NOT NULL UNIQUE,
  algorithm text NOT NULL DEFAULT 'AES-256-GCM+RSA-2048-OAEP',
  wrapped_dek text NOT NULL,
  public_key_fingerprint text NOT NULL,
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamp with time zone DEFAULT now(),
  CONSTRAINT security_key_metadata_pkey PRIMARY KEY (id)
);

-- Helper functions and signup profile trigger

-- SECURITY DEFINER helpers prevent infinite recursion inside profiles RLS policies.
CREATE OR REPLACE FUNCTION public.get_my_role()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role FROM public.profiles WHERE id = auth.uid();
$$;

-- Fungsi helper untuk mendapatkan tenant/owner effective user_id
CREATE OR REPLACE FUNCTION public.get_my_tenant_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT COALESCE(
    (SELECT CASE WHEN role = 'staff' AND owner_id IS NOT NULL THEN owner_id ELSE id END
     FROM public.profiles
     WHERE id = auth.uid()),
    auth.uid()
  );
$$;

-- Fungsi aman untuk validasi kode referral saat registrasi staf (tanpa membuka tabel profiles ke publik)
CREATE OR REPLACE FUNCTION public.find_owner_by_referral(p_code text)
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT id FROM public.profiles
  WHERE referral_code = upper(trim(p_code)) AND role = 'owner'
  LIMIT 1;
$$;

-- Trigger otomatis membuat profil saat user baru mendaftar di auth.users
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_raw_role text;
  v_final_role text;
  v_name text;
  v_owner_id uuid;
  v_referral text;
BEGIN
  v_raw_role := COALESCE(NEW.raw_user_meta_data->>'role', 'owner');
  IF v_raw_role = 'staff_direct' THEN
    v_final_role := 'staff';
  ELSIF v_raw_role IN ('owner', 'admin', 'staff', 'inactive') THEN
    v_final_role := v_raw_role;
  ELSE
    v_final_role := 'owner';
  END IF;

  v_name := COALESCE(NULLIF(NEW.raw_user_meta_data->>'full_name', ''), split_part(NEW.email, '@', 1), 'User');

  IF NEW.raw_user_meta_data->>'owner_id' IS NOT NULL AND NEW.raw_user_meta_data->>'owner_id' <> '' THEN
    v_owner_id := (NEW.raw_user_meta_data->>'owner_id')::uuid;
  ELSE
    v_owner_id := NULL;
  END IF;

  IF v_final_role = 'owner' THEN
    v_referral := 'SHP-' || upper(substring(md5(NEW.id::text || clock_timestamp()::text) from 1 for 6));
  ELSE
    v_referral := NULL;
  END IF;

  INSERT INTO public.profiles (id, role, name, owner_id, referral_code)
  VALUES (NEW.id, v_final_role, v_name, v_owner_id, v_referral)
  ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    role = EXCLUDED.role,
    owner_id = COALESCE(EXCLUDED.owner_id, public.profiles.owner_id);

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- View aman untuk halaman Manajemen Pegawai (terfilter sesuai tenant)
CREATE OR REPLACE VIEW public.profiles_last_seen AS
SELECT
  p.id,
  p.role,
  p.name,
  p.phone,
  p.phone_encrypted,
  p.owner_id,
  p.referral_code,
  p.created_at,
  p.last_seen,
  u.last_sign_in_at
FROM public.profiles p
LEFT JOIN auth.users u ON u.id = p.id
WHERE
  public.get_my_role() = 'admin'
  OR p.id = auth.uid()
  OR p.owner_id = auth.uid();

-- Row Level Security (multi-tenant isolation and RBAC)

ALTER TABLE public.farms ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.farm_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inventory_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.livestocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.feeding_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.weighing_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.harvest_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_key_metadata ENABLE ROW LEVEL SECURITY;

-- Policies: PROFILES
DROP POLICY IF EXISTS "profiles_select_policy" ON public.profiles;
CREATE POLICY "profiles_select_policy" ON public.profiles
  FOR SELECT USING (
    id = auth.uid()
    OR owner_id = auth.uid()
    OR public.get_my_role() = 'admin'
  );

DROP POLICY IF EXISTS "profiles_update_policy" ON public.profiles;
CREATE POLICY "profiles_update_policy" ON public.profiles
  FOR UPDATE USING (
    id = auth.uid()
    OR (owner_id = auth.uid() AND public.get_my_role() = 'owner')
    OR public.get_my_role() = 'admin'
  );

DROP POLICY IF EXISTS "profiles_delete_policy" ON public.profiles;
CREATE POLICY "profiles_delete_policy" ON public.profiles
  FOR DELETE USING (
    (owner_id = auth.uid() AND public.get_my_role() = 'owner')
    OR public.get_my_role() = 'admin'
  );

-- Policies: FARMS & FARM_MEMBERS
DROP POLICY IF EXISTS "farms_tenant_policy" ON public.farms;
CREATE POLICY "farms_tenant_policy" ON public.farms
  FOR ALL USING (owner_id = public.get_my_tenant_id() OR public.get_my_role() = 'admin');

DROP POLICY IF EXISTS "farm_members_tenant_policy" ON public.farm_members;
CREATE POLICY "farm_members_tenant_policy" ON public.farm_members
  FOR ALL USING (user_id = auth.uid() OR public.get_my_role() = 'admin');

-- Policies: TABEL OPERASIONAL (Cages, Livestocks, Inventory, Feeding, Health, Weighing, Harvest)
DO $$
DECLARE
  tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'cages', 'inventory_items', 'inventory_transactions',
    'livestocks', 'feeding_records', 'health_records',
    'weighing_records', 'harvest_records'
  ]
  LOOP
    EXECUTE format('DROP POLICY IF EXISTS "%s_select_tenant" ON public.%I;', tbl, tbl);
    EXECUTE format('CREATE POLICY "%s_select_tenant" ON public.%I FOR SELECT USING (user_id = public.get_my_tenant_id() OR public.get_my_role() = ''admin'');', tbl, tbl);

    EXECUTE format('DROP POLICY IF EXISTS "%s_insert_tenant" ON public.%I;', tbl, tbl);
    EXECUTE format('CREATE POLICY "%s_insert_tenant" ON public.%I FOR INSERT WITH CHECK (user_id = public.get_my_tenant_id() OR public.get_my_role() = ''admin'');', tbl, tbl);

    EXECUTE format('DROP POLICY IF EXISTS "%s_update_tenant" ON public.%I;', tbl, tbl);
    EXECUTE format('CREATE POLICY "%s_update_tenant" ON public.%I FOR UPDATE USING (user_id = public.get_my_tenant_id() OR public.get_my_role() = ''admin'');', tbl, tbl);

    EXECUTE format('DROP POLICY IF EXISTS "%s_delete_owner_admin" ON public.%I;', tbl, tbl);
    EXECUTE format('CREATE POLICY "%s_delete_owner_admin" ON public.%I FOR DELETE USING ((user_id = public.get_my_tenant_id() AND public.get_my_role() IN (''owner'', ''admin'')) OR public.get_my_role() = ''admin'');', tbl, tbl);
  END LOOP;
END $$;

-- Policies: AUDIT LOGS (Append-only: hanya INSERT & SELECT, tidak bisa UPDATE/DELETE lewat client)
DROP POLICY IF EXISTS "audit_logs_select_policy" ON public.audit_logs;
CREATE POLICY "audit_logs_select_policy" ON public.audit_logs
  FOR SELECT USING (
    (tenant_id = public.get_my_tenant_id() AND public.get_my_role() IN ('owner', 'admin'))
    OR (user_id = auth.uid())
    OR public.get_my_role() = 'admin'
  );

DROP POLICY IF EXISTS "audit_logs_insert_policy" ON public.audit_logs;
CREATE POLICY "audit_logs_insert_policy" ON public.audit_logs
  FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND user_id = auth.uid());

-- Policies: SECURITY KEY METADATA (hanya owner/admin yang bisa melihat metadata)
DROP POLICY IF EXISTS "security_key_metadata_select" ON public.security_key_metadata;
CREATE POLICY "security_key_metadata_select" ON public.security_key_metadata
  FOR SELECT USING (public.get_my_role() IN ('owner', 'admin'));

-- Grant akses schema & tabel ke role PostgREST (keamanan baris tetap dijaga penuh oleh RLS)
GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
GRANT ALL ON ALL TABLES IN SCHEMA public TO anon, authenticated, service_role;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO anon, authenticated, service_role;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO anon, authenticated, service_role;

-- Storage buckets

INSERT INTO storage.buckets (id, name, public)
VALUES
  ('avatars', 'avatars', true),
  ('harvest_photos', 'harvest_photos', true)
ON CONFLICT (id) DO NOTHING;

DROP POLICY IF EXISTS "Public read avatars" ON storage.objects;
CREATE POLICY "Public read avatars" ON storage.objects
  FOR SELECT USING (bucket_id = 'avatars');

DROP POLICY IF EXISTS "Auth upload avatars" ON storage.objects;
CREATE POLICY "Auth upload avatars" ON storage.objects
  FOR INSERT WITH CHECK (bucket_id = 'avatars' AND auth.uid() IS NOT NULL);

DROP POLICY IF EXISTS "Public read harvest_photos" ON storage.objects;
CREATE POLICY "Public read harvest_photos" ON storage.objects
  FOR SELECT USING (bucket_id = 'harvest_photos');

DROP POLICY IF EXISTS "Auth upload harvest_photos" ON storage.objects;
CREATE POLICY "Auth upload harvest_photos" ON storage.objects
  FOR INSERT WITH CHECK (bucket_id = 'harvest_photos' AND auth.uid() IS NOT NULL);
