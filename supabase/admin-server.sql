-- Desa Kakang — Admin server-verified (allowlist Supabase)
-- ============================================================================
-- PAKET INI BELUM DIJALANKAN. Justin menjalankannya manual di Supabase
-- SQL Editor setelah laporan diterima. File ini TIDAK berisi secret,
-- email, username, user_id, PIN, atau password siapa pun.
--
-- Tujuan:
-- - Hanya akun email permanen yang user_id-nya dimasukkan manual ke
--   allowlist privat oleh pemilik project (lewat dashboard/SQL Editor)
--   yang diakui admin oleh server.
-- - Client hanya bertanya lewat RPC public.is_desa_kakang_admin().
--   RPC menjawab boolean untuk auth.uid() pemanggil saat ini saja.
-- - Tidak ada fallback PIN lokal, query param, atau localStorage.
-- - Sebelum allowlist diisi, TIDAK ADA yang bisa masuk admin.
--
-- Urutan aktivasi (detail di laporan):
-- 1. Jalankan file ini sekali di SQL Editor (idempotent sebisa mungkin).
-- 2. Pemilik akun mendaftar akun EMAIL online di game, konfirmasi email,
--    masuk, lalu pastikan username profil online terbentuk.
-- 3. Justin menjalankan TEMPLATE INSERT di bagian bawah file ini setelah
--    mengganti placeholder username dengan username profil pemilik.
-- 4. Pemilik keluar/masuk lagi bila perlu, lalu Login Admin di game;
--    client memanggil RPC dan panel hanya terbuka bila server menjawab true.
--
-- Catatan username: hardening.sql menolak username yang mengandung kata
-- terlarang (mis. admin / kakangarif / official). Username profil admin
-- harus lolos aturan itu; allowlist tetap berdasarkan user_id, bukan nama.
-- ============================================================================

begin;

-- Schema privat yang sama dengan hardening.sql. Tidak diekspos Data API.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Allowlist admin privat.
-- Hanya pemilik project (postgres/service role lewat dashboard) yang bisa
-- membaca/mengubah tabel ini. Client anon/authenticated tidak diberi grant
-- apa pun dan tidak ada policy RLS untuk mereka (deny-all dari sisi client).
-- ---------------------------------------------------------------------------

create table if not exists private.desa_kakang_admins (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null default 'admin',
  created_at timestamptz not null default now(),
  revoked_at timestamptz,

  constraint desa_kakang_admins_role_check check (
    role in ('owner', 'admin')
  )
);

-- Untuk pemasangan ulang di atas versi awal tabel yang mungkin belum
-- punya kolom revoked_at.
alter table private.desa_kakang_admins
  add column if not exists revoked_at timestamptz;

alter table private.desa_kakang_admins enable row level security;
revoke all on table private.desa_kakang_admins
  from public, anon, authenticated;

comment on table private.desa_kakang_admins is
  'Allowlist admin Desa Kakang. Privat: hanya dashboard/service role. Client hanya boleh bertanya lewat RPC is_desa_kakang_admin(). Cabut akses dengan mengisi revoked_at atau menghapus baris lewat dashboard.';

-- ---------------------------------------------------------------------------
-- Audit log admin sederhana (privat).
-- Hanya kejadian "akses admin diberikan" yang dicatat, dan dibatasi
-- maksimal satu baris per user per 15 menit di dalam RPC, supaya RPC ini
-- tidak bisa dipakai membanjiri tabel. Penolakan tidak dicatat agar
-- pemanggil tidak sah tidak bisa mengisi storage. Tidak ada grant client.
-- ---------------------------------------------------------------------------

create table if not exists private.desa_kakang_admin_audit (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users (id) on delete set null,
  event text not null,
  created_at timestamptz not null default now(),

  constraint desa_kakang_admin_audit_event_check check (
    event in ('admin_check_granted')
  )
);

alter table private.desa_kakang_admin_audit enable row level security;
revoke all on table private.desa_kakang_admin_audit
  from public, anon, authenticated;

create index if not exists desa_kakang_admin_audit_user_time_idx
  on private.desa_kakang_admin_audit (user_id, created_at desc);

comment on table private.desa_kakang_admin_audit is
  'Audit privat cek admin Desa Kakang yang diberikan server (dibatasi 1 baris/user/15 menit, dibersihkan >180 hari). Tanpa email/PIN/password.';

-- ---------------------------------------------------------------------------
-- RPC: apakah pemanggil saat ini admin Desa Kakang?
--
-- Syarat SEMUA harus terpenuhi:
-- 1. Ada sesi authenticated (auth.uid() tidak null).
-- 2. Bukan guest anonymous (claim JWT is_anonymous ditolak; guest Supabase
--    memakai role authenticated yang sama dengan user permanen).
-- 3. Akun Auth punya email yang sudah terkonfirmasi dan tidak sedang
--    dibanned/dihapus.
-- 4. user_id ada di allowlist privat dan belum dicabut (revoked_at null).
--
-- Fungsi security definer karena client tidak boleh membaca allowlist.
-- search_path dikunci dan semua objek ditulis fully-qualified.
-- user_id tidak pernah diterima dari client.
-- ---------------------------------------------------------------------------

create or replace function public.is_desa_kakang_admin()
returns boolean
language plpgsql
security definer
set search_path = private, public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_is_anonymous boolean :=
    coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false);
  v_granted boolean := false;
begin
  if v_user_id is null or v_is_anonymous then
    return false;
  end if;

  select exists (
    select 1
    from private.desa_kakang_admins as a
    join auth.users as u
      on u.id = a.user_id
    where a.user_id = v_user_id
      and a.revoked_at is null
      and a.role in ('owner', 'admin')
      and u.email is not null
      and u.email_confirmed_at is not null
      and u.deleted_at is null
      and (u.banned_until is null or u.banned_until < now())
  )
  into v_granted;

  if v_granted then
    -- Audit terthrottle + pembersihan oportunistik baris lama milik user ini.
    delete from private.desa_kakang_admin_audit
    where user_id = v_user_id
      and created_at < now() - interval '180 days';

    insert into private.desa_kakang_admin_audit (user_id, event)
    select v_user_id, 'admin_check_granted'
    where not exists (
      select 1
      from private.desa_kakang_admin_audit
      where user_id = v_user_id
        and event = 'admin_check_granted'
        and created_at > now() - interval '15 minutes'
    );
  end if;

  return v_granted;
end;
$$;

comment on function public.is_desa_kakang_admin() is
  'True hanya bila pemanggil saat ini akun email terkonfirmasi (bukan anonymous) dan user_id-nya ada di allowlist privat admin Desa Kakang.';

-- Hanya authenticated yang boleh bertanya. Anon/public tidak.
revoke all on function public.is_desa_kakang_admin()
  from public, anon, authenticated;
grant execute on function public.is_desa_kakang_admin()
  to authenticated;

commit;

-- ============================================================================
-- QUERY VERIFIKASI (jalankan terpisah setelah commit di atas)
-- ============================================================================
--
-- 1. RLS aktif di kedua tabel privat (hasil: true, true).
-- select tablename, rowsecurity
-- from pg_tables
-- where schemaname = 'private'
--   and tablename in ('desa_kakang_admins', 'desa_kakang_admin_audit')
-- order by tablename;
--
-- 2. Client tidak punya akses tabel allowlist/audit sama sekali
--    (semua hasil harus false).
-- select
--   has_table_privilege('anon', 'private.desa_kakang_admins', 'select') as anon_admins_select,
--   has_table_privilege('authenticated', 'private.desa_kakang_admins', 'select') as auth_admins_select,
--   has_table_privilege('authenticated', 'private.desa_kakang_admins', 'insert') as auth_admins_insert,
--   has_table_privilege('authenticated', 'private.desa_kakang_admins', 'update') as auth_admins_update,
--   has_table_privilege('authenticated', 'private.desa_kakang_admins', 'delete') as auth_admins_delete,
--   has_table_privilege('anon', 'private.desa_kakang_admin_audit', 'select') as anon_audit_select,
--   has_table_privilege('authenticated', 'private.desa_kakang_admin_audit', 'select') as auth_audit_select,
--   has_table_privilege('authenticated', 'private.desa_kakang_admin_audit', 'insert') as auth_audit_insert;
--
-- 3. Tidak ada policy client di tabel privat (hasil: 0 baris).
-- select schemaname, tablename, policyname, roles, cmd
-- from pg_policies
-- where schemaname = 'private'
--   and tablename in ('desa_kakang_admins', 'desa_kakang_admin_audit');
--
-- 4. Execute RPC hanya authenticated (hasil: false, true).
-- select
--   has_function_privilege('anon', 'public.is_desa_kakang_admin()', 'execute') as anon_can_execute,
--   has_function_privilege('authenticated', 'public.is_desa_kakang_admin()', 'execute') as auth_can_execute;
--
-- 5. Isi allowlist saat ini (hanya terlihat dari dashboard/SQL Editor).
--    Sebelum template insert dijalankan, hasil harus 0 baris dan karena
--    itu belum ada siapa pun yang bisa masuk admin.
-- select a.user_id, p.username, a.role, a.created_at, a.revoked_at
-- from private.desa_kakang_admins as a
-- left join public.profiles as p on p.id = a.user_id
-- order by a.created_at;
--
-- 6. Audit cek admin yang diberikan (dashboard saja).
-- select user_id, event, created_at
-- from private.desa_kakang_admin_audit
-- order by created_at desc
-- limit 20;

-- ============================================================================
-- TEMPLATE INSERT ALLOWLIST — JANGAN JALANKAN APA ADANYA.
-- Ganti placeholder username di bawah dengan username profil online pemilik
-- akun (yang ia berikan setelah daftar email + konfirmasi + masuk game),
-- baru jalankan blok ini sekali di SQL Editor. Blok ini gagal dengan pesan
-- jelas bila username tidak ditemukan / email belum terkonfirmasi, dan
-- tidak memasukkan siapa pun dalam keadaan itu.
-- ============================================================================
--
-- do $$
-- declare
--   v_username text := 'GANTI_USERNAME_ONLINE_PEMILIK';
--   v_user_id uuid;
-- begin
--   select p.id
--   into v_user_id
--   from public.profiles as p
--   join auth.users as u on u.id = p.id
--   where lower(p.username::text) = lower(v_username)
--     and u.email is not null
--     and u.email_confirmed_at is not null
--     and u.deleted_at is null;
--
--   if v_user_id is null then
--     raise exception
--       'Username profil % tidak ditemukan atau email akunnya belum terkonfirmasi. Allowlist tidak diubah.',
--       v_username;
--   end if;
--
--   insert into private.desa_kakang_admins (user_id, role, revoked_at)
--   values (v_user_id, 'owner', null)
--   on conflict (user_id) do update
--   set role = excluded.role,
--       revoked_at = null;
--
--   raise notice 'Allowlist admin aktif untuk username %.', v_username;
-- end;
-- $$;

-- ============================================================================
-- TEMPLATE CABUT AKSES (dashboard saja, ganti placeholder dulu).
-- Setelah dicabut, RPC langsung menjawab false; client yang sedang di mode
-- uji akan dikeluarkan saat panel dibuka lagi (revalidasi server) atau saat
-- logout/reload.
-- ============================================================================
--
-- update private.desa_kakang_admins as a
-- set revoked_at = now()
-- from public.profiles as p
-- where p.id = a.user_id
--   and lower(p.username::text) = lower('GANTI_USERNAME_ONLINE_PEMILIK');
