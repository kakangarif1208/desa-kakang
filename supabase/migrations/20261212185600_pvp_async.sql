-- Desa Kakang — PvP Async Antar Pemain Asli (MVP "PvP Casual")
-- ============================================================================
-- PAKET INI BELUM DIJALANKAN. Justin menjalankannya manual di Supabase
-- SQL Editor SETELAH QA, lalu publish client. File ini idempotent sebisa
-- mungkin dan TIDAK berisi secret/email/username/user_id siapa pun.
--
-- Prasyarat urutan: schema.sql -> hardening.sql -> admin-server.sql -> file ini.
--
-- Desain (keputusan tim):
-- - PvP asli HANYA akun email terkonfirmasi (bukan anonymous/guest) yang
--   punya profil. Guest/local hanya latihan NPC di client.
-- - Akun di allowlist admin (private.desa_kakang_admins, belum dicabut)
--   DITOLAK semua RPC PvP dan tidak pernah masuk pool lawan. Owner menguji
--   PvP memakai akun email kedua biasa.
-- - Snapshot pertahanan diturunkan SERVER dari player_saves.save_data
--   pemanggil (client cloud-save dulu). Client tidak mengirim snapshot.
--   Hanya bangunan Desa Utama allowlist, hanya type/x/y/level.
-- - Tabel PvP di schema public tetapi RLS deny-all + revoke semua grant
--   anon/authenticated: akses HANYA lewat RPC security definer di bawah.
-- - Token match 256-bit hanya dikembalikan sekali per reservasi/rotasi;
--   server menyimpan SHA-256 hash-nya saja.
-- - Anti delete/recreate: private.pvp_abuse_state (counter harian, shield,
--   rating_seeded, last_delete_at) dan private.pvp_pair_cooldowns
--   (tombstone pasangan >=24 jam) TIDAK dihapus delete_my_online_data,
--   jadi hapus data + daftar ulang tidak mereset cap/cooldown/shield/seed.
-- - Jebakan tidak ditampilkan di minimap penyerang, tetapi snapshot ada
--   di HP penyerang (battle client-side): jebakan TIDAK dijamin rahasia.
--
-- BATAS KEJUJURAN (penting): hasil battle (persen hancur, pasukan, durasi)
-- dihitung client dan TIDAK bisa diverifikasi penuh tanpa server simulasi.
-- Client yang dimodifikasi masih bisa mengarang hasil dalam batas validasi
-- (token sekali pakai, cap pasukan/durasi/loot/trofi harian, cooldown pair,
-- shield). Karena itu fitur ini dilabeli "PvP Casual" di UI, loot dicetak
-- sistem (bukan diambil dari defender) dengan cap, dan trofi PvP disimpan
-- server (pvp_ratings) terpisah dari trofi lokal/NPC.
-- ============================================================================

begin;

create extension if not exists pgcrypto;
-- Catatan: di Supabase pgcrypto bisa terpasang di schema public ATAU
-- extensions; fungsi yang memakai digest()/gen_random_bytes() mencantumkan
-- keduanya di search_path supaya aman di dua-duanya.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 1. Perluas rate limit hardening dengan aksi PvP (aksi lama dipertahankan).
-- ---------------------------------------------------------------------------

do $$
begin
  if exists (
    select 1 from pg_constraint
    where conname = 'online_rate_limit_events_action_check'
      and conrelid = 'private.online_rate_limit_events'::regclass
  ) then
    alter table private.online_rate_limit_events
      drop constraint online_rate_limit_events_action_check;
  end if;
  alter table private.online_rate_limit_events
    add constraint online_rate_limit_events_action_check check (
      action in (
        'save', 'import', 'stats', 'delete_online_data',
        'pvp_publish', 'pvp_unpublish', 'pvp_matchmake', 'pvp_submit',
        'pvp_cancel', 'pvp_read'
      )
    );
end;
$$;

create or replace function private.consume_online_rate_limit(
  p_user_id uuid,
  p_action text,
  p_max_events integer,
  p_window interval
)
returns void
language plpgsql
security definer
set search_path = private, public
as $$
declare
  v_count integer;
  v_oldest timestamptz;
  v_retry_seconds integer;
begin
  if p_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  if p_action not in (
       'save', 'import', 'stats', 'delete_online_data',
       'pvp_publish', 'pvp_unpublish', 'pvp_matchmake', 'pvp_submit',
       'pvp_cancel', 'pvp_read'
     )
     or p_max_events is null or p_max_events <= 0
     or p_window is null or p_window <= interval '0 seconds' then
    raise exception 'invalid_rate_limit_config' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(
    hashtextextended(
      'desa-kakang-rate:' || p_user_id::text || ':' || p_action, 0
    )
  );

  delete from private.online_rate_limit_events
  where user_id = p_user_id
    and action = p_action
    and created_at < now() - interval '7 days';

  select count(*)::integer, min(created_at)
  into v_count, v_oldest
  from private.online_rate_limit_events
  where user_id = p_user_id
    and action = p_action
    and created_at > now() - p_window;

  if v_count >= p_max_events then
    v_retry_seconds := greatest(
      1,
      ceil(extract(epoch from (v_oldest + p_window - now())))::integer
    );
    raise exception
      'rate_limited_%: Terlalu sering. Tunggu sekitar % detik lalu coba lagi.',
      p_action, v_retry_seconds
      using errcode = 'P0001';
  end if;

  insert into private.online_rate_limit_events (user_id, action)
  values (p_user_id, p_action);
end;
$$;

revoke all on function private.consume_online_rate_limit(uuid, text, integer, interval)
  from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. Tabel PvP (RPC-only, deny-all untuk client).
-- ---------------------------------------------------------------------------

create table if not exists public.pvp_defenses (
  user_id uuid primary key references auth.users (id) on delete cascade,
  active boolean not null default true,
  snapshot jsonb not null,
  snapshot_hash text not null,
  defense_power integer not null default 0,
  loot_gold_pool integer not null default 50,
  loot_elixir_pool integer not null default 50,
  village_level integer not null default 1,
  building_count integer not null default 0,
  shield_until timestamptz,
  published_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint pvp_defenses_snapshot_array check (jsonb_typeof(snapshot) = 'array'),
  constraint pvp_defenses_snapshot_size check (octet_length(snapshot::text) <= 16384),
  constraint pvp_defenses_power_nonnegative check (defense_power >= 0),
  constraint pvp_defenses_loot_pool_range check (
    loot_gold_pool between 0 and 600 and loot_elixir_pool between 0 and 600
  ),
  constraint pvp_defenses_village_level_range check (village_level between 1 and 50),
  constraint pvp_defenses_building_count_range check (building_count between 0 and 81)
);

create table if not exists public.pvp_ratings (
  user_id uuid primary key references auth.users (id) on delete cascade,
  trophies integer not null default 0,
  wins integer not null default 0,
  losses integer not null default 0,
  attacks integer not null default 0,
  defenses integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint pvp_ratings_trophies_nonnegative check (trophies >= 0),
  constraint pvp_ratings_counts_nonnegative check (
    wins >= 0 and losses >= 0 and attacks >= 0 and defenses >= 0
  )
);

create table if not exists public.pvp_matches (
  id uuid primary key default gen_random_uuid(),
  attacker_id uuid not null references auth.users (id) on delete cascade,
  defender_id uuid not null references auth.users (id) on delete cascade,
  status text not null default 'reserved',
  is_revenge boolean not null default false,
  revenge_of uuid references public.pvp_matches (id) on delete set null,
  token_hash text,
  snapshot jsonb not null,
  snapshot_hash text not null,
  defense_power integer not null default 0,
  loot_gold_pool integer not null default 50,
  loot_elixir_pool integer not null default 50,
  attacker_username text,
  defender_username text,
  defender_display_name text,
  defender_avatar_id text,
  defender_level integer not null default 1,
  attacker_trophies_at_match integer not null default 0,
  defender_trophies_at_match integer not null default 0,
  snapshot_published_at timestamptz,
  reserved_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '10 minutes'),
  completed_at timestamptz,
  destruction integer,
  townhall_destroyed boolean,
  stars integer,
  troops_used jsonb,
  duration_sec integer,
  loot_gold integer not null default 0,
  loot_elixir integer not null default 0,
  attacker_trophy_delta integer not null default 0,
  defender_trophy_delta integer not null default 0,
  defender_shield_until timestamptz,
  result_payload jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint pvp_matches_status_check check (
    status in ('reserved', 'completed', 'cancelled', 'expired')
  ),
  constraint pvp_matches_not_self check (attacker_id <> defender_id),
  constraint pvp_matches_snapshot_array check (jsonb_typeof(snapshot) = 'array'),
  constraint pvp_matches_snapshot_size check (octet_length(snapshot::text) <= 16384),
  constraint pvp_matches_destruction_range check (
    destruction is null or destruction between 0 and 100
  ),
  constraint pvp_matches_stars_range check (stars is null or stars between 0 and 3),
  constraint pvp_matches_duration_range check (
    duration_sec is null or duration_sec between 0 and 240
  ),
  constraint pvp_matches_loot_range check (
    loot_gold between 0 and 600 and loot_elixir between 0 and 600
  )
);

-- Satu reservasi aktif per attacker dan per defender.
create unique index if not exists pvp_matches_one_reserved_attacker_idx
  on public.pvp_matches (attacker_id) where status = 'reserved';
create unique index if not exists pvp_matches_one_reserved_defender_idx
  on public.pvp_matches (defender_id) where status = 'reserved';
-- Balas dendam sekali per match asal (reservasi batal/kedaluwarsa boleh coba lagi).
create unique index if not exists pvp_matches_revenge_once_idx
  on public.pvp_matches (revenge_of)
  where revenge_of is not null and status in ('reserved', 'completed');
create index if not exists pvp_matches_reserved_expiry_idx
  on public.pvp_matches (expires_at) where status = 'reserved';
create index if not exists pvp_matches_attacker_completed_idx
  on public.pvp_matches (attacker_id, completed_at desc) where status = 'completed';
create index if not exists pvp_matches_defender_completed_idx
  on public.pvp_matches (defender_id, completed_at desc) where status = 'completed';
create index if not exists pvp_matches_pair_idx
  on public.pvp_matches (attacker_id, defender_id, created_at desc);
create index if not exists pvp_matches_pair_reverse_idx
  on public.pvp_matches (defender_id, attacker_id, created_at desc);
create index if not exists pvp_defenses_pool_idx
  on public.pvp_defenses (active, shield_until, published_at desc);
create index if not exists pvp_ratings_trophies_idx
  on public.pvp_ratings (trophies desc, updated_at asc);

alter table public.pvp_matches
  add column if not exists spells_used jsonb;

-- Anti-abuse persisten: SENGAJA tanpa FK ke auth.users dan TIDAK dihapus
-- delete_my_online_data. Counter direset per hari Asia/Jakarta di RPC;
-- shield/rating_seeded/last_delete_at bertahan lintas hapus data.
create table if not exists private.pvp_abuse_state (
  user_id uuid primary key,
  day date not null default (now() at time zone 'Asia/Jakarta')::date,
  attacks integer not null default 0,
  loot_gold integer not null default 0,
  loot_elixir integer not null default 0,
  trophy_net integer not null default 0,
  defender_trophy_gain integer not null default 0,
  defender_trophy_loss integer not null default 0,
  defender_losses integer not null default 0,
  shield_until timestamptz,
  rating_seeded boolean not null default false,
  last_delete_at timestamptz,
  updated_at timestamptz not null default now(),
  constraint pvp_abuse_counts_nonnegative check (
    attacks >= 0 and loot_gold >= 0 and loot_elixir >= 0
    and defender_trophy_gain >= 0 and defender_trophy_loss >= 0
    and defender_losses >= 0
  )
);

-- Tombstone cooldown pasangan (hash tak-berurutan, tanpa user_id mentah).
-- completed: 24 jam; cancelled/expired: 45 menit; revenge bypass.
-- Bertahan >=24 jam dan tidak dihapus delete_my_online_data.
create table if not exists private.pvp_pair_cooldowns (
  pair_hash text primary key,
  last_at timestamptz not null default now(),
  last_status text not null,
  constraint pvp_pair_status_check check (
    last_status in ('completed', 'cancelled', 'expired')
  )
);
create index if not exists pvp_pair_cooldowns_last_at_idx
  on private.pvp_pair_cooldowns (last_at);

alter table public.pvp_defenses enable row level security;
alter table public.pvp_ratings enable row level security;
alter table public.pvp_matches enable row level security;
alter table private.pvp_abuse_state enable row level security;
alter table private.pvp_pair_cooldowns enable row level security;
revoke all on table public.pvp_defenses from public, anon, authenticated;
revoke all on table public.pvp_ratings from public, anon, authenticated;
revoke all on table public.pvp_matches from public, anon, authenticated;
revoke all on table private.pvp_abuse_state from public, anon, authenticated;
revoke all on table private.pvp_pair_cooldowns from public, anon, authenticated;

-- Drop policy lama apa pun di tabel PvP secara eksplisit (idempotent
-- bila file dijalankan ulang di atas instalasi yang pernah diubah).
do $$
declare
  v_policy record;
begin
  for v_policy in
    select schemaname, tablename, policyname
    from pg_policies
    where (schemaname = 'public'
           and tablename in ('pvp_defenses', 'pvp_ratings', 'pvp_matches'))
       or (schemaname = 'private'
           and tablename in ('pvp_abuse_state', 'pvp_pair_cooldowns'))
  loop
    execute format('drop policy if exists %I on %I.%I',
                   v_policy.policyname, v_policy.schemaname, v_policy.tablename);
  end loop;
end;
$$;
-- Sengaja TIDAK ada policy: deny-all. Satu-satunya jalan adalah RPC di bawah.

comment on table public.pvp_defenses is
  'Snapshot pertahanan PvP Casual hasil sanitasi server dari cloud save. RPC-only, deny-all client.';
comment on table public.pvp_ratings is
  'Trofi PvP Casual milik server, terpisah dari trofi lokal/NPC. RPC-only, deny-all client.';
comment on table public.pvp_matches is
  'Reservasi dan hasil match PvP Casual. Token hanya disimpan sebagai SHA-256 hash. RPC-only, deny-all client.';
comment on table private.pvp_abuse_state is
  'Counter anti-abuse PvP persisten lintas delete_my_online_data: cap harian, shield, rating_seeded. RPC-only.';
comment on table private.pvp_pair_cooldowns is
  'Tombstone cooldown pasangan PvP (hash) persisten lintas delete_my_online_data. RPC-only.';

-- ---------------------------------------------------------------------------
-- 3. Helper privat.
-- ---------------------------------------------------------------------------

-- Angka aman dari jsonb (null bila bukan angka finite).
create or replace function private.pvp_num(p_value jsonb)
returns numeric
language sql
immutable
set search_path = private, public
as $$
  select case
    when p_value is not null and jsonb_typeof(p_value) = 'number'
      then (p_value #>> '{}')::numeric
    else null
  end;
$$;

-- Apakah user boleh ikut PvP (dipakai untuk pool lawan).
create or replace function private.pvp_is_eligible_user(p_user_id uuid)
returns boolean
language sql
stable
security definer
set search_path = private, public
as $$
  select exists (
    select 1
    from auth.users as u
    join public.profiles as p on p.id = u.id
    where u.id = p_user_id
      and coalesce(u.is_anonymous, false) = false
      and u.email is not null
      and u.email_confirmed_at is not null
      and u.deleted_at is null
      and (u.banned_until is null or u.banned_until < now())
      and not exists (
        select 1 from private.desa_kakang_admins as a
        where a.user_id = u.id and a.revoked_at is null
      )
  );
$$;

-- Gerbang pemanggil RPC: raise kode jelas bila tidak memenuhi syarat.
create or replace function private.pvp_require_eligible()
returns uuid
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_user_id uuid := auth.uid();
  v_is_anonymous boolean :=
    coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false);
  v_user record;
begin
  if v_user_id is null then
    raise exception 'pvp_not_authenticated: Masuk online dulu untuk PvP.'
      using errcode = '28000';
  end if;
  if v_is_anonymous then
    raise exception 'pvp_email_required: PvP antar pemain asli hanya untuk akun email terkonfirmasi. Tamu Online hanya bisa latihan lawan NPC.'
      using errcode = '42501';
  end if;

  select u.email, u.email_confirmed_at, u.is_anonymous,
         u.deleted_at, u.banned_until
  into v_user
  from auth.users as u
  where u.id = v_user_id;

  if not found
     or coalesce(v_user.is_anonymous, false)
     or v_user.email is null
     or v_user.email_confirmed_at is null
     or v_user.deleted_at is not null
     or (v_user.banned_until is not null and v_user.banned_until >= now()) then
    raise exception 'pvp_email_required: PvP antar pemain asli hanya untuk akun email terkonfirmasi. Tamu Online hanya bisa latihan lawan NPC.'
      using errcode = '42501';
  end if;

  if exists (
    select 1 from private.desa_kakang_admins as a
    where a.user_id = v_user_id and a.revoked_at is null
  ) then
    raise exception 'pvp_admin_excluded: Akun admin tidak ikut PvP. Uji PvP memakai akun email kedua biasa.'
      using errcode = '42501';
  end if;

  if not exists (select 1 from public.profiles as p where p.id = v_user_id) then
    raise exception 'pvp_profile_required: Buat profil online (username) dulu untuk ikut PvP.'
      using errcode = '42501';
  end if;

  return v_user_id;
end;
$$;

-- Taruhan trofi dasar dari selisih trofi.
create or replace function private.pvp_stake(p_attacker integer, p_defender integer)
returns integer
language sql
immutable
set search_path = private, public
as $$
  select greatest(8, least(32,
    round(16 + (coalesce(p_defender, 0) - coalesce(p_attacker, 0)) / 25.0)::integer
  ));
$$;

-- Hash pasangan tak-berurutan untuk tombstone cooldown.
create or replace function private.pvp_pair_hash(p_a uuid, p_b uuid)
returns text
language sql
immutable
security definer
set search_path = private, public, extensions
as $$
  select encode(digest(
    least(p_a::text, p_b::text) || ':' || greatest(p_a::text, p_b::text),
    'sha256'), 'hex');
$$;

-- Kapan cooldown pasangan berakhir: completed 24 jam, batal/kedaluwarsa
-- 45 menit. Perbandingan tombstone WAJIB memakai expiry ini, bukan
-- last_at mentah: revenge yang batal/kedaluwarsa SETELAH match completed
-- tidak boleh menurunkan (downgrade) cooldown 24 jam yang masih aktif
-- menjadi 45 menit.
create or replace function private.pvp_pair_expiry(
  p_status text, p_at timestamptz
)
returns timestamptz
language sql
stable
set search_path = private, public
as $$
  select p_at + case when p_status = 'completed'
                     then interval '24 hours'
                     else interval '45 minutes' end;
$$;

-- Tulis/perbarui tombstone cooldown pasangan: hanya bila expiry baru
-- LEBIH LAMA dari expiry tersimpan (tidak pernah downgrade).
create or replace function private.pvp_write_pair_tombstone(
  p_attacker uuid, p_defender uuid, p_status text, p_at timestamptz
)
returns void
language sql
security definer
set search_path = private, public, extensions
as $$
  insert into private.pvp_pair_cooldowns (pair_hash, last_at, last_status)
  values (private.pvp_pair_hash(p_attacker, p_defender),
          coalesce(p_at, now()), p_status)
  on conflict (pair_hash) do update
    set last_at = excluded.last_at, last_status = excluded.last_status
    where private.pvp_pair_expiry(excluded.last_status, excluded.last_at)
        > private.pvp_pair_expiry(
            private.pvp_pair_cooldowns.last_status,
            private.pvp_pair_cooldowns.last_at);
$$;

-- Pastikan baris abuse ada (backfill counter hari ini dari match bila
-- baris baru dibuat di atas data lama), reset counter bila ganti hari
-- Asia/Jakarta. p_lock=true mengunci baris (for update) untuk submit;
-- pemanggil matchmaking memakai p_lock=false supaya tidak memegang
-- kunci abuse sambil mengunci pertahanan kandidat.
create or replace function private.pvp_abuse_ensure(
  p_user_id uuid, p_lock boolean default false
)
returns private.pvp_abuse_state
language plpgsql
security definer
set search_path = private, public
as $$
declare
  v_today date := (now() at time zone 'Asia/Jakarta')::date;
  v_row private.pvp_abuse_state;
begin
  insert into private.pvp_abuse_state (
    user_id, day, attacks, loot_gold, loot_elixir, trophy_net,
    defender_trophy_gain, defender_trophy_loss, defender_losses,
    shield_until, rating_seeded
  )
  select
    p_user_id, v_today,
    (select count(*)::integer from public.pvp_matches as m
      where m.attacker_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select coalesce(sum(m.loot_gold), 0)::integer from public.pvp_matches as m
      where m.attacker_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select coalesce(sum(m.loot_elixir), 0)::integer from public.pvp_matches as m
      where m.attacker_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select coalesce(sum(m.attacker_trophy_delta), 0)::integer
      from public.pvp_matches as m
      where m.attacker_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select coalesce(sum(greatest(m.defender_trophy_delta, 0)), 0)::integer
      from public.pvp_matches as m
      where m.defender_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select coalesce(sum(greatest(-m.defender_trophy_delta, 0)), 0)::integer
      from public.pvp_matches as m
      where m.defender_id = p_user_id and m.status = 'completed'
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select count(*)::integer from public.pvp_matches as m
      where m.defender_id = p_user_id and m.status = 'completed'
        and m.defender_trophy_delta < 0
        and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today),
    (select d.shield_until from public.pvp_defenses as d
      where d.user_id = p_user_id),
    exists (select 1 from public.pvp_ratings as r where r.user_id = p_user_id)
  on conflict (user_id) do nothing;

  if p_lock then
    select a.* into v_row
    from private.pvp_abuse_state as a
    where a.user_id = p_user_id
    for update;
  else
    select a.* into v_row
    from private.pvp_abuse_state as a
    where a.user_id = p_user_id;
  end if;

  if v_row.day < v_today then
    update private.pvp_abuse_state as a
    set day = v_today, attacks = 0, loot_gold = 0, loot_elixir = 0,
        trophy_net = 0, defender_trophy_gain = 0,
        defender_trophy_loss = 0, defender_losses = 0,
        updated_at = now()
    where a.user_id = p_user_id
      and a.day < v_today
    returning a.* into v_row;
    if v_row.user_id is null then
      select a.* into v_row
      from private.pvp_abuse_state as a where a.user_id = p_user_id;
    end if;
  end if;
  return v_row;
end;
$$;

-- Tandai reservasi kedaluwarsa (token dimatikan) + tombstone 45 menit.
-- Hanya baris yang bisa dikunci (skip locked), maks 100 per panggilan;
-- pemanggil WAJIB rate-limit dulu. Tombstone >7 hari dibersihkan.
create or replace function private.pvp_expire_reservations()
returns void
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_m record;
begin
  for v_m in
    select m.id, m.attacker_id, m.defender_id
    from public.pvp_matches as m
    where m.status = 'reserved' and m.expires_at <= now()
    order by m.expires_at
    limit 100
    for update skip locked
  loop
    update public.pvp_matches as m
    set status = 'expired', token_hash = null, updated_at = now()
    where m.id = v_m.id and m.status = 'reserved';
    perform private.pvp_write_pair_tombstone(
      v_m.attacker_id, v_m.defender_id, 'expired', now());
  end loop;
  delete from private.pvp_pair_cooldowns
  where last_at < now() - interval '7 days';
end;
$$;

-- Ringkasan status PvP milik user (tanpa token).
create or replace function private.pvp_status_json(p_user_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = private, public
as $$
declare
  v_profile record;
  v_defense record;
  v_rating record;
  v_match record;
  v_today date := (now() at time zone 'Asia/Jakarta')::date;
  v_attacks_today integer := 0;
  v_loot_gold_today integer := 0;
  v_loot_elixir_today integer := 0;
begin
  select p.username::text as username, p.display_name, p.avatar_id
  into v_profile from public.profiles as p where p.id = p_user_id;

  select d.* into v_defense
  from public.pvp_defenses as d where d.user_id = p_user_id;

  select r.* into v_rating
  from public.pvp_ratings as r where r.user_id = p_user_id;

  select m.id, m.expires_at, m.is_revenge, m.defender_username
  into v_match
  from public.pvp_matches as m
  where m.attacker_id = p_user_id and m.status = 'reserved'
    and m.expires_at > now()
  limit 1;

  select count(*)::integer,
         coalesce(sum(m.loot_gold), 0)::integer,
         coalesce(sum(m.loot_elixir), 0)::integer
  into v_attacks_today, v_loot_gold_today, v_loot_elixir_today
  from public.pvp_matches as m
  where m.attacker_id = p_user_id and m.status = 'completed'
    and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today;

  -- Counter abuse persisten menang bila lebih besar (mis. setelah
  -- delete/recreate match lama sudah hilang tetapi cap hari ini tetap).
  declare
    v_abuse private.pvp_abuse_state;
  begin
    select a.* into v_abuse
    from private.pvp_abuse_state as a where a.user_id = p_user_id;
    if v_abuse.user_id is not null and v_abuse.day = v_today then
      v_attacks_today := greatest(v_attacks_today, v_abuse.attacks);
      v_loot_gold_today := greatest(v_loot_gold_today, v_abuse.loot_gold);
      v_loot_elixir_today := greatest(v_loot_elixir_today, v_abuse.loot_elixir);
    end if;
    if v_defense.user_id is not null
       and v_abuse.shield_until is not null
       and (v_defense.shield_until is null
            or v_abuse.shield_until > v_defense.shield_until) then
      v_defense.shield_until := v_abuse.shield_until;
    end if;
  end;

  return jsonb_build_object(
    'eligible', true,
    'username', v_profile.username,
    'display_name', v_profile.display_name,
    'avatar_id', v_profile.avatar_id,
    'defense', case when v_defense.user_id is null then null else jsonb_build_object(
      'active', v_defense.active,
      'snapshot', v_defense.snapshot,
      'defense_power', v_defense.defense_power,
      'loot_gold_pool', v_defense.loot_gold_pool,
      'loot_elixir_pool', v_defense.loot_elixir_pool,
      'village_level', v_defense.village_level,
      'building_count', v_defense.building_count,
      'shield_until', v_defense.shield_until,
      'shield_active', v_defense.shield_until is not null and v_defense.shield_until > now(),
      'published_at', v_defense.published_at
    ) end,
    'rating', case when v_rating.user_id is null then null else jsonb_build_object(
      'trophies', v_rating.trophies,
      'wins', v_rating.wins,
      'losses', v_rating.losses,
      'attacks', v_rating.attacks,
      'defenses', v_rating.defenses
    ) end,
    'active_match', case when v_match.id is null then null else jsonb_build_object(
      'match_id', v_match.id,
      'expires_at', v_match.expires_at,
      'is_revenge', v_match.is_revenge,
      'defender_username', v_match.defender_username
    ) end,
    'today', jsonb_build_object(
      'attacks_completed', v_attacks_today,
      'attacks_left', greatest(0, 20 - v_attacks_today),
      'loot_gold_today', v_loot_gold_today,
      'loot_elixir_today', v_loot_elixir_today
    ),
    'server_time', now()
  );
end;
$$;

-- Payload match reservasi (token plaintext hanya lewat sini, sekali per rotasi).
create or replace function private.pvp_match_json(p_match_id uuid, p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = private, public
as $$
declare
  v_m record;
  v_stake integer;
begin
  select m.* into v_m from public.pvp_matches as m where m.id = p_match_id;
  if not found then
    raise exception 'pvp_match_not_found' using errcode = 'P0002';
  end if;
  v_stake := private.pvp_stake(v_m.attacker_trophies_at_match, v_m.defender_trophies_at_match);

  return jsonb_build_object(
    'status', 'reserved',
    'match_id', v_m.id,
    'token', p_token,
    'expires_at', v_m.expires_at,
    'is_revenge', v_m.is_revenge,
    'opponent', jsonb_build_object(
      'username', v_m.defender_username,
      'display_name', v_m.defender_display_name,
      'avatar_id', v_m.defender_avatar_id,
      'level', v_m.defender_level,
      'trophies', v_m.defender_trophies_at_match,
      'defense_power', v_m.defense_power,
      -- Jebakan (bomb/spring) tidak dihitung sebagai bangunan lawan.
      'building_count', (
        select count(*)::integer
        from jsonb_array_elements(v_m.snapshot) as e
        where coalesce(e ->> 'type', '') not in ('bomb', 'spring')
      ),
      'loot_gold_pool', v_m.loot_gold_pool,
      'loot_elixir_pool', v_m.loot_elixir_pool,
      'snapshot', v_m.snapshot,
      'snapshot_published_at', v_m.snapshot_published_at
    ),
    'trophy_estimate', jsonb_build_object(
      'win_1star', greatest(4, round(v_stake / 3.0)::integer),
      'win_2star', greatest(4, round(v_stake * 2 / 3.0)::integer),
      'win_3star', greatest(4, v_stake),
      'loss', -greatest(4, least(16, round(v_stake / 2.0)::integer))
    ),
    'server_time', now()
  );
end;
$$;

revoke all on function private.pvp_num(jsonb) from public, anon, authenticated;
revoke all on function private.pvp_is_eligible_user(uuid) from public, anon, authenticated;
revoke all on function private.pvp_require_eligible() from public, anon, authenticated;
revoke all on function private.pvp_stake(integer, integer) from public, anon, authenticated;
revoke all on function private.pvp_pair_hash(uuid, uuid) from public, anon, authenticated;
revoke all on function private.pvp_pair_expiry(text, timestamptz) from public, anon, authenticated;
revoke all on function private.pvp_write_pair_tombstone(uuid, uuid, text, timestamptz) from public, anon, authenticated;
revoke all on function private.pvp_abuse_ensure(uuid, boolean) from public, anon, authenticated;
revoke all on function private.pvp_expire_reservations() from public, anon, authenticated;
revoke all on function private.pvp_status_json(uuid) from public, anon, authenticated;
revoke all on function private.pvp_match_json(uuid, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 4. RPC publish_pvp_defense(p_active): snapshot dari cloud save server.
--    Republish TIDAK mereset shield. Rate publish 6/jam; opt-out
--    publish(false) bucket terpisah longgar 60/jam dan hanya untuk
--    transisi aktif->nonaktif (sudah nonaktif/belum ada = no-write,
--    tanpa bakar kuota), jadi opt-out tidak terblokir limit publish.
--    Urutan kunci selaras submit/delete: lock_online_user, lalu
--    defense -> rating -> abuse_state.
-- ---------------------------------------------------------------------------

create or replace function public.publish_pvp_defense(p_active boolean default true)
returns jsonb
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
  v_save jsonb;
  v_buildings jsonb;
  v_snapshot jsonb;
  v_townhall_count integer;
  v_countable integer;
  v_power integer;
  v_gold numeric;
  v_elixir numeric;
  v_trophies numeric;
  v_level numeric;
  v_abuse private.pvp_abuse_state;
  v_defense_active boolean;
  v_seeded_before boolean;
  v_rating_inserted_id uuid;
begin
  -- Serialisasi per user dengan save/delete (advisory lock yang sama),
  -- sebelum kunci baris defense -> rating -> abuse_state di bawah.
  perform private.lock_online_user(v_user_id);

  -- B6: publish(false) SEBELUM rate limit publish. Sudah nonaktif atau
  -- belum ada pertahanan = no-write (tidak error, tidak membakar kuota,
  -- tidak menulis updated_at berulang). Transisi aktif->nonaktif memakai
  -- bucket terpisah longgar pvp_unpublish 60/jam supaya opt-out tidak
  -- terblokir limit publish 6/jam tetapi tetap tidak bisa spam tulis.
  if coalesce(p_active, true) = false then
    select d.active into v_defense_active
    from public.pvp_defenses as d
    where d.user_id = v_user_id
    for update;
    if v_defense_active is null or v_defense_active = false then
      return private.pvp_status_json(v_user_id);
    end if;
    perform private.consume_online_rate_limit(
      v_user_id, 'pvp_unpublish', 60, interval '1 hour'
    );
    update public.pvp_defenses as d
    set active = false, updated_at = now()
    where d.user_id = v_user_id and d.active = true;
    return private.pvp_status_json(v_user_id);
  end if;

  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_publish', 6, interval '1 hour'
  );
  -- abuse_state SENGAJA belum di-ensure/dikunci di sini: kunci baris
  -- diambil belakangan dengan urutan defense -> rating -> abuse_state
  -- (selaras submit/delete) setelah snapshot selesai dihitung.
  select a.rating_seeded into v_seeded_before
  from private.pvp_abuse_state as a
  where a.user_id = v_user_id;

  select ps.save_data into v_save
  from public.player_saves as ps
  where ps.user_id = v_user_id;

  if v_save is null then
    raise exception 'pvp_no_cloud_save: Simpan progres ke Cloud dulu, lalu terbitkan pertahanan PvP dari cloud save itu.'
      using errcode = 'P0002';
  end if;

  v_buildings := v_save -> 'buildings';
  if v_buildings is null or jsonb_typeof(v_buildings) <> 'array' then
    raise exception 'pvp_invalid_defense: Cloud save tidak punya daftar bangunan Desa Utama yang valid.'
      using errcode = '22023';
  end if;
  if jsonb_array_length(v_buildings) > 256 then
    raise exception 'pvp_invalid_defense: Daftar bangunan cloud save terlalu besar (maks 256).'
      using errcode = '22023';
  end if;

  -- Sanitasi: allowlist tipe Desa Utama, koordinat 0..8 unik (pertama menang),
  -- level clamp 1..10, bom/pegas maks 4, hanya type/x/y/level yang disimpan.
  with raw as (
    select elem, ord
    from jsonb_array_elements(v_buildings) with ordinality as t(elem, ord)
    where jsonb_typeof(elem) = 'object'
      and (elem ->> 'type') in (
        'townhall', 'goldmine', 'elixirmine', 'goldstore', 'barracks',
        'camp', 'cannon', 'tower', 'wall', 'bomb', 'spring'
      )
      and private.pvp_num(elem -> 'x') is not null
      and private.pvp_num(elem -> 'y') is not null
      and private.pvp_num(elem -> 'x') = floor(private.pvp_num(elem -> 'x'))
      and private.pvp_num(elem -> 'y') = floor(private.pvp_num(elem -> 'y'))
      and private.pvp_num(elem -> 'x') between 0 and 8
      and private.pvp_num(elem -> 'y') between 0 and 8
  ),
  dedup as (
    select distinct on (x, y) type, x, y, level, ord
    from (
      select
        elem ->> 'type' as type,
        private.pvp_num(elem -> 'x')::integer as x,
        private.pvp_num(elem -> 'y')::integer as y,
        greatest(1, least(10,
          coalesce(floor(least(1000000::numeric,
            greatest(-1000000::numeric, private.pvp_num(elem -> 'level'))))::integer, 1)
        )) as level,
        ord
      from raw
    ) as s
    order by x, y, ord
  ),
  capped as (
    -- Cap per jenis anti-farming (shop client tidak punya limit keras
    -- selain petak 9x9): meriam/menara 12, kamp 8, barak 4, tambang/
    -- pengumpul 8, gudang 6, tembok 40, jebakan 4 per jenis.
    select type, x, y, level
    from (
      select d.*,
        row_number() over (partition by type order by y, x) as rn
      from dedup as d
    ) as c
    where rn <= case type
      when 'townhall' then 1
      when 'cannon' then 12
      when 'tower' then 12
      when 'camp' then 8
      when 'barracks' then 4
      when 'goldmine' then 8
      when 'elixirmine' then 8
      when 'goldstore' then 6
      when 'wall' then 40
      when 'bomb' then 4
      when 'spring' then 4
      else 0
    end
  ),
  capped_total as (
    -- Total bangunan utama (countable) maks 60; Balai Desa dan
    -- pertahanan diprioritaskan bila snapshot harus dipangkas.
    select type, x, y, level
    from (
      select c.*,
        case when c.type in ('wall', 'bomb', 'spring') then 0
             else row_number() over (
               partition by (c.type in ('wall', 'bomb', 'spring'))
               order by case c.type
                          when 'townhall' then 0
                          when 'cannon' then 1
                          when 'tower' then 2
                          else 3
                        end, c.y, c.x)
        end as countable_rn
      from capped as c
    ) as t
    where countable_rn <= 60
  )
  select
    coalesce(jsonb_agg(
      jsonb_build_object('type', type, 'x', x, 'y', y, 'level', level)
      order by y, x
    ), '[]'::jsonb),
    count(*) filter (where type = 'townhall')::integer,
    count(*) filter (where type not in ('wall', 'bomb', 'spring'))::integer,
    coalesce(sum(level * case type
      when 'townhall' then 120
      when 'cannon' then 90
      when 'tower' then 80
      when 'wall' then 15
      when 'bomb' then 25
      when 'spring' then 25
      else 30
    end), 0)::integer
  into v_snapshot, v_townhall_count, v_countable, v_power
  from capped_total;

  if v_townhall_count <> 1 then
    raise exception 'pvp_invalid_defense: Desa Utama harus punya tepat 1 Balai Desa untuk PvP (cloud save punya %).', v_townhall_count
      using errcode = '22023';
  end if;
  if v_countable < 4 then
    raise exception 'pvp_invalid_defense: Desa Utama butuh minimal 4 bangunan utama (di luar tembok/jebakan) untuk PvP.'
      using errcode = '22023';
  end if;
  if octet_length(v_snapshot::text) > 16384 then
    raise exception 'pvp_invalid_defense: Snapshot pertahanan terlalu besar.'
      using errcode = '22023';
  end if;

  -- Clamp numeric SEBELUM cast integer (anti overflow nilai raksasa).
  v_gold := least(1000000000::numeric,
    greatest(0, coalesce(private.pvp_num(v_save -> 'gold'), 0)));
  v_elixir := least(1000000000::numeric,
    greatest(0, coalesce(private.pvp_num(v_save -> 'elixir'), 0)));
  v_trophies := least(1000000000::numeric,
    greatest(-1000000000::numeric,
      coalesce(private.pvp_num(v_save -> 'trophies'), 0)));
  v_level := least(1000000000::numeric,
    greatest(-1000000000::numeric,
      coalesce(private.pvp_num(v_save -> 'level'), 1)));

  -- Kunci baris urutan kanonik defense -> rating -> abuse_state
  -- (sama seperti submit/delete, anti deadlock antar-RPC).
  perform 1 from public.pvp_defenses as d
  where d.user_id = v_user_id
  for update;
  perform 1 from public.pvp_ratings as r
  where r.user_id = v_user_id
  for update;

  -- Seed rating SEKALI seumur akun dari trofi save, clamp 0..300
  -- (rendah supaya seed palsu tidak menggelembungkan rating).
  -- rating_seeded persisten di abuse state: setelah delete/recreate
  -- rating dibuat ulang dari 0, TIDAK di-seed lagi dari save.
  -- Baris rating dibuat 0 dulu (masih urutan rating sebelum abuse);
  -- seed diterapkan setelah abuse dikunci, hanya bila baris ini yang
  -- baru dibuat DAN belum pernah di-seed. Abuse belum ada + rating
  -- sudah ada (mis. dibuat submit sebagai defender) = dianggap seeded,
  -- sama seperti backfill pvp_abuse_ensure.
  insert into public.pvp_ratings (user_id, trophies)
  values (v_user_id, 0)
  on conflict (user_id) do nothing
  returning user_id into v_rating_inserted_id;
  if v_seeded_before is null then
    v_seeded_before := v_rating_inserted_id is null;
  end if;

  v_abuse := private.pvp_abuse_ensure(v_user_id, true);
  if v_rating_inserted_id is not null and not v_seeded_before then
    update public.pvp_ratings as r
    set trophies = greatest(0, least(300, floor(v_trophies)::integer)),
        updated_at = now()
    where r.user_id = v_user_id;
  end if;
  update private.pvp_abuse_state as a
  set rating_seeded = true, updated_at = now()
  where a.user_id = v_user_id;

  insert into public.pvp_defenses as d (
    user_id, active, snapshot, snapshot_hash, defense_power,
    loot_gold_pool, loot_elixir_pool, village_level, building_count,
    shield_until, published_at, updated_at
  ) values (
    v_user_id,
    coalesce(p_active, true),
    v_snapshot,
    encode(digest(v_snapshot::text, 'sha256'), 'hex'),
    v_power,
    greatest(50, least(600, round(least(v_gold, 100000::numeric) * 0.10)::integer)),
    greatest(50, least(600, round(least(v_elixir, 100000::numeric) * 0.10)::integer)),
    greatest(1, least(50, floor(least(v_level, 1000000::numeric))::integer)),
    jsonb_array_length(v_snapshot),
    v_abuse.shield_until, now(), now()
  )
  on conflict (user_id) do update set
    active = excluded.active,
    snapshot = excluded.snapshot,
    snapshot_hash = excluded.snapshot_hash,
    defense_power = excluded.defense_power,
    loot_gold_pool = excluded.loot_gold_pool,
    loot_elixir_pool = excluded.loot_elixir_pool,
    village_level = excluded.village_level,
    building_count = excluded.building_count,
    shield_until = nullif(greatest(
      coalesce(public.pvp_defenses.shield_until, '-infinity'::timestamptz),
      coalesce(excluded.shield_until, '-infinity'::timestamptz)
    ), '-infinity'::timestamptz),
    published_at = now(),
    updated_at = now();
    -- shield_until = yang paling lama dari pertahanan/abuse state:
    -- republish dan delete/recreate tidak mereset shield.
  update private.pvp_abuse_state as a
  set shield_until = (
        select d.shield_until from public.pvp_defenses as d
        where d.user_id = v_user_id),
      updated_at = now()
  where a.user_id = v_user_id;

  return private.pvp_status_json(v_user_id);
end;
$$;

-- ---------------------------------------------------------------------------
-- 5. RPC get_my_pvp_status()
-- ---------------------------------------------------------------------------

create or replace function public.get_my_pvp_status()
returns jsonb
language plpgsql
security definer
set search_path = private, public
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
begin
  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_read', 120, interval '1 hour'
  );
  perform private.pvp_expire_reservations();
  return private.pvp_status_json(v_user_id);
end;
$$;

-- ---------------------------------------------------------------------------
-- 6. RPC find_pvp_match(p_revenge_match_id): reservasi + token 10 menit.
--    Panggilan ulang saat reservasi aktif = rotasi token, match sama
--    (idempotent untuk reload), expiry diperpanjang maks 20 menit total.
--    Tidak ada lawan = {status:'no_opponent'}, bukan error.
-- ---------------------------------------------------------------------------

create or replace function public.find_pvp_match(p_revenge_match_id uuid default null)
returns jsonb
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
  v_my_defense record;
  v_my_rating record;
  v_my_profile record;
  v_existing record;
  v_token text;
  v_attacks_today integer;
  v_original record;
  v_candidate record;
  v_band integer;
  v_attempt integer;
  v_new_match_id uuid;
  v_abuse private.pvp_abuse_state;
begin
  -- Bucket matchmake dikonsumsi SEMUA panggilan find, termasuk
  -- rotasi token reservasi aktif, sebelum expire apa pun.
  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_matchmake', 20, interval '10 minutes'
  );
  perform private.pvp_expire_reservations();
  v_abuse := private.pvp_abuse_ensure(v_user_id, false);

  select d.* into v_my_defense
  from public.pvp_defenses as d where d.user_id = v_user_id;
  select r.* into v_my_rating
  from public.pvp_ratings as r where r.user_id = v_user_id;

  if v_my_defense.user_id is null or not v_my_defense.active
     or v_my_rating.user_id is null then
    raise exception 'pvp_defense_required: Terbitkan pertahanan PvP Desa Utama dulu (tab Pertahanan) sebelum mencari lawan.'
      using errcode = '42501';
  end if;

  select p.username::text as username into v_my_profile
  from public.profiles as p where p.id = v_user_id;

  -- Reservasi aktif milik pemanggil: rotasi token, kembalikan match sama.
  -- B4: select for update + update ... status='reserved' returning;
  -- bila ternyata sudah tidak reserved (balapan cancel/expire/submit),
  -- evaluasi ulang ke matchmaking baru, jangan kembalikan match basi.
  select m.* into v_existing
  from public.pvp_matches as m
  where m.attacker_id = v_user_id and m.status = 'reserved'
  limit 1
  for update;

  if v_existing.id is not null then
    if v_existing.expires_at <= now() then
      update public.pvp_matches as m
      set status = 'expired', token_hash = null, updated_at = now()
      where m.id = v_existing.id and m.status = 'reserved';
      perform private.pvp_write_pair_tombstone(
        v_existing.attacker_id, v_existing.defender_id, 'expired', now());
      v_existing := null;
    else
      v_token := encode(gen_random_bytes(32), 'hex');
      update public.pvp_matches as m
      set token_hash = encode(digest(v_token, 'sha256'), 'hex'),
          expires_at = greatest(
            m.expires_at,
            least(now() + interval '10 minutes',
                  m.reserved_at + interval '20 minutes')
          ),
          updated_at = now()
      where m.id = v_existing.id
        and m.status = 'reserved'
        and m.expires_at > now()
      returning m.* into v_existing;
      if v_existing.id is not null then
        return private.pvp_match_json(v_existing.id, v_token);
      end if;
      -- v_existing null: reservasi berubah di tengah jalan, lanjut
      -- evaluasi ulang (daily limit + matchmaking/revenge di bawah).
    end if;
  end if;

  select count(*)::integer into v_attacks_today
  from public.pvp_matches as m
  where m.attacker_id = v_user_id and m.status = 'completed'
    and (m.completed_at at time zone 'Asia/Jakarta')::date
        = (now() at time zone 'Asia/Jakarta')::date;

  v_attacks_today := greatest(v_attacks_today, coalesce(v_abuse.attacks, 0));
  if v_attacks_today >= 20 then
    raise exception 'pvp_daily_attack_limit: Batas 20 serangan PvP selesai per hari tercapai. Coba lagi besok, atau latihan lawan NPC.'
      using errcode = 'P0001';
  end if;

  -- ---------------- Balas dendam ----------------
  if p_revenge_match_id is not null then
    select m.* into v_original
    from public.pvp_matches as m
    where m.id = p_revenge_match_id
      and m.status = 'completed'
      and m.defender_id = v_user_id
      and m.is_revenge = false
      and m.completed_at > now() - interval '7 days';

    if v_original.id is null then
      raise exception 'pvp_revenge_invalid: Balas dendam tidak tersedia (match tidak ditemukan, sudah lewat 7 hari, atau bukan serangan ke desamu).'
        using errcode = '42501';
    end if;

    if exists (
      select 1 from public.pvp_matches as m
      where m.revenge_of = v_original.id
        and m.status in ('reserved', 'completed')
    ) then
      raise exception 'pvp_revenge_used: Balas dendam untuk serangan itu sudah dipakai.'
        using errcode = '42501';
    end if;

    -- Target: pertahanan aktif + masih eligible. Shield dan cooldown pair
    -- sengaja dilewati untuk balas dendam.
    select d.user_id, d.snapshot, d.snapshot_hash, d.defense_power,
           d.loot_gold_pool, d.loot_elixir_pool, d.village_level,
           d.published_at,
           r.trophies as defender_trophies,
           p.username::text as defender_username,
           p.display_name as defender_display_name,
           p.avatar_id as defender_avatar_id
    into v_candidate
    from public.pvp_defenses as d
    join public.pvp_ratings as r on r.user_id = d.user_id
    join public.profiles as p on p.id = d.user_id
    where d.user_id = v_original.attacker_id
      and d.active = true
      and private.pvp_is_eligible_user(d.user_id)
    for update of d;

    if v_candidate.user_id is null then
      raise exception 'pvp_revenge_target_unavailable: Lawan balas dendam sedang tidak menerbitkan pertahanan PvP aktif.'
        using errcode = 'P0002';
    end if;

    if exists (
      select 1 from public.pvp_matches as m
      where m.defender_id = v_candidate.user_id and m.status = 'reserved'
        and m.expires_at > now()
    ) then
      raise exception 'pvp_revenge_target_reserved: Desa lawan sedang diserang pemain lain. Balas dendam tidak hangus; coba lagi beberapa menit.'
        using errcode = 'P0001';
    end if;

    v_token := encode(gen_random_bytes(32), 'hex');
    begin
      insert into public.pvp_matches (
        attacker_id, defender_id, status, is_revenge, revenge_of,
        token_hash, snapshot, snapshot_hash, defense_power,
        loot_gold_pool, loot_elixir_pool,
        attacker_username, defender_username, defender_display_name,
        defender_avatar_id, defender_level,
        attacker_trophies_at_match, defender_trophies_at_match,
        snapshot_published_at, reserved_at, expires_at
      ) values (
        v_user_id, v_candidate.user_id, 'reserved', true, v_original.id,
        encode(digest(v_token, 'sha256'), 'hex'),
        v_candidate.snapshot, v_candidate.snapshot_hash,
        v_candidate.defense_power,
        v_candidate.loot_gold_pool, v_candidate.loot_elixir_pool,
        v_my_profile.username, v_candidate.defender_username,
        v_candidate.defender_display_name, v_candidate.defender_avatar_id,
        v_candidate.village_level,
        v_my_rating.trophies, v_candidate.defender_trophies,
        v_candidate.published_at, now(), now() + interval '10 minutes'
      )
      returning id into v_new_match_id;
    exception when unique_violation then
      if exists (
        select 1 from public.pvp_matches as m
        where m.revenge_of = v_original.id
          and m.status in ('reserved', 'completed')
      ) then
        raise exception 'pvp_revenge_used: Balas dendam untuk serangan itu sudah dipakai.'
          using errcode = '42501';
      end if;
      raise exception 'pvp_revenge_target_reserved: Desa lawan sedang diserang pemain lain. Balas dendam tidak hangus; coba lagi beberapa menit.'
        using errcode = 'P0001';
    end;

    return private.pvp_match_json(v_new_match_id, v_token);
  end if;

  -- ---------------- Matchmaking normal ----------------
  for v_attempt in 1..6 loop
    v_candidate := null;

    foreach v_band in array array[150, 300, 600, -1] loop
      select d.user_id, d.snapshot, d.snapshot_hash, d.defense_power,
             d.loot_gold_pool, d.loot_elixir_pool, d.village_level,
             d.published_at,
             r.trophies as defender_trophies,
             p.username::text as defender_username,
             p.display_name as defender_display_name,
             p.avatar_id as defender_avatar_id
      into v_candidate
      from public.pvp_defenses as d
      join public.pvp_ratings as r on r.user_id = d.user_id
      join public.profiles as p on p.id = d.user_id
      where d.active = true
        and d.user_id <> v_user_id
        and d.published_at > now() - interval '30 days'
        and (d.shield_until is null or d.shield_until <= now())
        and not exists (
          select 1 from private.pvp_abuse_state as a
          where a.user_id = d.user_id
            and a.shield_until is not null and a.shield_until > now()
        )
        and (v_band < 0 or abs(r.trophies - v_my_rating.trophies) <= v_band)
        and private.pvp_is_eligible_user(d.user_id)
        -- tidak sedang direservasi penyerang lain
        and not exists (
          select 1 from public.pvp_matches as m
          where m.defender_id = d.user_id and m.status = 'reserved'
        )
        -- baru saja diserang siapa pun (<30 menit): beri napas
        and not exists (
          select 1 from public.pvp_matches as m
          where m.defender_id = d.user_id and m.status = 'completed'
            and m.completed_at > now() - interval '30 minutes'
        )
        -- Cooldown pair dua arah: selesai 24 jam, batal/kedaluwarsa
        -- 45 menit. Revenge bypass (jalur terpisah di atas).
        and not exists (
          select 1 from public.pvp_matches as m
          where ((m.attacker_id = v_user_id and m.defender_id = d.user_id)
              or (m.attacker_id = d.user_id and m.defender_id = v_user_id))
            and ((m.status = 'completed'
                  and m.completed_at > now() - interval '24 hours')
              or (m.status in ('cancelled', 'expired')
                  and m.updated_at > now() - interval '45 minutes'))
        )
        -- Tombstone persisten: tetap berlaku walau match dihapus
        -- lewat delete_my_online_data.
        and not exists (
          select 1 from private.pvp_pair_cooldowns as pc
          where pc.pair_hash = private.pvp_pair_hash(v_user_id, d.user_id)
            and ((pc.last_status = 'completed'
                  and pc.last_at > now() - interval '24 hours')
              or (pc.last_status in ('cancelled', 'expired')
                  and pc.last_at > now() - interval '45 minutes'))
        )
      order by random()
      limit 1
      for update of d skip locked;

      exit when v_candidate.user_id is not null;
    end loop;

    if v_candidate.user_id is null then
      return jsonb_build_object(
        'status', 'no_opponent',
        'message', 'Belum ada lawan PvP yang tersedia sekarang. Ajak teman menerbitkan pertahanan, atau latihan lawan NPC dulu.',
        'server_time', now()
      );
    end if;

    v_token := encode(gen_random_bytes(32), 'hex');
    begin
      insert into public.pvp_matches (
        attacker_id, defender_id, status, is_revenge, revenge_of,
        token_hash, snapshot, snapshot_hash, defense_power,
        loot_gold_pool, loot_elixir_pool,
        attacker_username, defender_username, defender_display_name,
        defender_avatar_id, defender_level,
        attacker_trophies_at_match, defender_trophies_at_match,
        snapshot_published_at, reserved_at, expires_at
      ) values (
        v_user_id, v_candidate.user_id, 'reserved', false, null,
        encode(digest(v_token, 'sha256'), 'hex'),
        v_candidate.snapshot, v_candidate.snapshot_hash,
        v_candidate.defense_power,
        v_candidate.loot_gold_pool, v_candidate.loot_elixir_pool,
        v_my_profile.username, v_candidate.defender_username,
        v_candidate.defender_display_name, v_candidate.defender_avatar_id,
        v_candidate.village_level,
        v_my_rating.trophies, v_candidate.defender_trophies,
        v_candidate.published_at, now(), now() + interval '10 minutes'
      )
      returning id into v_new_match_id;
      return private.pvp_match_json(v_new_match_id, v_token);
    exception when unique_violation then
      -- Balapan reservasi: coba kandidat lain. Bila ternyata pemanggil
      -- sendiri yang sudah punya reservasi, panggilan find berikutnya
      -- mengembalikannya (rotasi token).
      continue;
    end;
  end loop;

  return jsonb_build_object(
    'status', 'no_opponent',
    'message', 'Semua lawan yang cocok sedang diserang pemain lain. Coba lagi beberapa menit.',
    'server_time', now()
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- 7. RPC cancel_pvp_match(p_match_id): batal sebelum battle (Lewati).
-- ---------------------------------------------------------------------------

create or replace function public.cancel_pvp_match(p_match_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = private, public
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
  v_match record;
begin
  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_cancel', 60, interval '1 hour'
  );

  select m.* into v_match
  from public.pvp_matches as m
  where m.id = p_match_id
  for update;

  if v_match.id is null or v_match.attacker_id <> v_user_id then
    raise exception 'pvp_match_not_found: Reservasi PvP tidak ditemukan.'
      using errcode = 'P0002';
  end if;

  if v_match.status = 'completed' then
    raise exception 'pvp_match_completed: Serangan ini sudah selesai dan tidak bisa dibatalkan.'
      using errcode = '42501';
  end if;

  if v_match.status = 'reserved' and v_match.expires_at <= now() then
    update public.pvp_matches as m
    set status = 'expired', token_hash = null, updated_at = now()
    where m.id = v_match.id;
    perform private.pvp_write_pair_tombstone(
      v_match.attacker_id, v_match.defender_id, 'expired', now());
    return jsonb_build_object('status', 'expired', 'match_id', v_match.id);
  end if;

  if v_match.status = 'reserved' then
    update public.pvp_matches as m
    set status = 'cancelled', token_hash = null, updated_at = now()
    where m.id = v_match.id;
    perform private.pvp_write_pair_tombstone(
      v_match.attacker_id, v_match.defender_id, 'cancelled', now());
  end if;

  return jsonb_build_object(
    'status', case when v_match.status = 'expired' then 'expired' else 'cancelled' end,
    'match_id', v_match.id
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- 8. RPC submit_pvp_result(...): atomik, token sekali pakai, replay aman.
--    Bintang, loot, trofi, dan shield dihitung SERVER dari persen hancur.
-- ---------------------------------------------------------------------------

-- Signature lama (tanpa spells) dibuang supaya tidak ada overload ambigu.
drop function if exists public.submit_pvp_result(uuid, text, integer, boolean, jsonb, integer);

create or replace function public.submit_pvp_result(
  p_match_id uuid,
  p_token text,
  p_destruction integer,
  p_townhall_destroyed boolean,
  p_troops_used jsonb,
  p_duration_sec integer,
  p_spells_used jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
  v_match record;
  v_token_hash text;
  v_troops jsonb := '{}'::jsonb;
  v_key text;
  v_val numeric;
  v_total_troops integer := 0;
  v_stars integer;
  v_today date := (now() at time zone 'Asia/Jakarta')::date;
  v_loot_gold integer;
  v_loot_elixir integer;
  v_loot_gold_today integer;
  v_loot_elixir_today integer;
  v_stake integer;
  v_atk_trophies integer;
  v_def_trophies integer;
  v_atk_delta integer;
  v_def_delta integer;
  v_atk_net_today integer;
  v_def_loss_sum_today integer;
  v_def_credited_losses_today integer;
  v_shield_hours integer := 0;
  v_def_shield_until timestamptz;
  v_own_shield_until timestamptz;
  v_result jsonb;
  v_spells jsonb := '{}'::jsonb;
  v_total_spells integer := 0;
  v_atk_abuse private.pvp_abuse_state;
  v_def_abuse private.pvp_abuse_state;
  v_first_id uuid;
  v_second_id uuid;
  v_def_gain_today integer := 0;
begin
  -- Token persis 64 hex kecil (32 byte gen_random_bytes -> hex).
  if p_match_id is null or p_token is null
     or p_token !~ '^[0-9a-f]{64}$' then
    raise exception 'pvp_invalid_token: Token match PvP tidak valid.'
      using errcode = '42501';
  end if;
  v_token_hash := encode(digest(p_token, 'sha256'), 'hex');

  select m.* into v_match
  from public.pvp_matches as m
  where m.id = p_match_id
  for update;

  if v_match.id is null or v_match.attacker_id <> v_user_id then
    raise exception 'pvp_match_not_found: Match PvP tidak ditemukan untuk akun ini.'
      using errcode = 'P0002';
  end if;

  -- Normalisasi pasukan dulu (allowlist pasukan Desa Utama) supaya
  -- perbandingan replay konsisten.
  if p_troops_used is null or jsonb_typeof(p_troops_used) <> 'object' then
    raise exception 'pvp_invalid_result: Data pasukan tidak valid.'
      using errcode = '22023';
  end if;
  if exists (
    select 1 from jsonb_object_keys(p_troops_used) as k
    where k not in ('barb', 'archer', 'giant', 'justin', 'wizard', 'dragon')
  ) then
    raise exception 'pvp_invalid_result: Ada pasukan di luar Desa Utama.'
      using errcode = '22023';
  end if;
  foreach v_key in array array['barb', 'archer', 'giant', 'justin', 'wizard', 'dragon'] loop
    v_val := private.pvp_num(p_troops_used -> v_key);
    if v_val is null then
      if p_troops_used ? v_key then
        raise exception 'pvp_invalid_result: Jumlah pasukan tidak valid.'
          using errcode = '22023';
      end if;
      v_val := 0;
    end if;
    -- Cap per jenis 100, hero justin maks 1 (kapasitas kamp client
    -- 10 + 10*level per kamp, jadi total >80 itu normal).
    if v_val <> floor(v_val) or v_val < 0
       or v_val > (case when v_key = 'justin' then 1 else 100 end) then
      raise exception 'pvp_invalid_result: Jumlah pasukan per jenis maks 100 (hero maks 1).'
        using errcode = '22023';
    end if;
    v_total_troops := v_total_troops + v_val::integer;
    if v_val > 0 then
      v_troops := v_troops || jsonb_build_object(v_key, v_val::integer);
    end if;
  end loop;
  if v_total_troops > 200 then
    raise exception 'pvp_invalid_result: Total pasukan maks 200.'
      using errcode = '22023';
  end if;

  -- Normalisasi spell (allowlist, maks 4 per jenis sesuai stok client).
  if p_spells_used is null then
    p_spells_used := '{}'::jsonb;
  end if;
  if jsonb_typeof(p_spells_used) <> 'object' then
    raise exception 'pvp_invalid_result: Data spell tidak valid.'
      using errcode = '22023';
  end if;
  if exists (
    select 1 from jsonb_object_keys(p_spells_used) as k
    where k not in ('lightning', 'heal', 'invis')
  ) then
    raise exception 'pvp_invalid_result: Ada spell di luar Desa Utama.'
      using errcode = '22023';
  end if;
  foreach v_key in array array['lightning', 'heal', 'invis'] loop
    v_val := private.pvp_num(p_spells_used -> v_key);
    if v_val is null then
      if p_spells_used ? v_key then
        raise exception 'pvp_invalid_result: Jumlah spell tidak valid.'
          using errcode = '22023';
      end if;
      v_val := 0;
    end if;
    if v_val <> floor(v_val) or v_val < 0 or v_val > 4 then
      raise exception 'pvp_invalid_result: Jumlah spell per jenis maks 4.'
        using errcode = '22023';
    end if;
    v_total_spells := v_total_spells + v_val::integer;
    if v_val > 0 then
      v_spells := v_spells || jsonb_build_object(v_key, v_val::integer);
    end if;
  end loop;

  -- Replay hasil yang sama: kembalikan hasil tersimpan, tanpa kredit dobel.
  if v_match.status = 'completed' then
    if v_match.token_hash is distinct from v_token_hash then
      raise exception 'pvp_invalid_token: Token match PvP tidak valid.'
        using errcode = '42501';
    end if;
    if v_match.destruction is distinct from p_destruction
       or v_match.townhall_destroyed is distinct from coalesce(p_townhall_destroyed, false)
       or coalesce(v_match.troops_used, '{}'::jsonb) is distinct from v_troops
       or coalesce(v_match.spells_used, '{}'::jsonb) is distinct from v_spells
       or v_match.duration_sec is distinct from p_duration_sec then
      raise exception 'pvp_result_conflict: Hasil serangan ini sudah tercatat dengan data berbeda.'
        using errcode = '42501';
    end if;
    return coalesce(v_match.result_payload, '{}'::jsonb)
      || jsonb_build_object('already_submitted', true);
  end if;

  if v_match.status = 'cancelled' then
    raise exception 'pvp_match_cancelled: Reservasi ini sudah dibatalkan.'
      using errcode = '42501';
  end if;
  if v_match.status = 'expired' or v_match.expires_at <= now() then
    if v_match.status = 'reserved' then
      update public.pvp_matches as m
      set status = 'expired', token_hash = null, updated_at = now()
      where m.id = v_match.id;
      perform private.pvp_write_pair_tombstone(
        v_match.attacker_id, v_match.defender_id, 'expired', now());
    end if;
    raise exception 'pvp_match_expired: Reservasi lawan sudah kedaluwarsa. Cari lawan lagi ya.'
      using errcode = '42501';
  end if;
  if v_match.token_hash is distinct from v_token_hash then
    raise exception 'pvp_invalid_token: Token match PvP tidak valid.'
      using errcode = '42501';
  end if;

  -- Validasi hasil.
  if p_destruction is null or p_destruction < 0 or p_destruction > 100 then
    raise exception 'pvp_invalid_result: Persen kehancuran harus 0-100.'
      using errcode = '22023';
  end if;
  if p_duration_sec is null or p_duration_sec < 0 or p_duration_sec > 240 then
    raise exception 'pvp_invalid_result: Durasi serangan tidak valid.'
      using errcode = '22023';
  end if;
  if p_destruction > 0 and v_total_troops = 0 and v_total_spells = 0 then
    raise exception 'pvp_invalid_result: Kehancuran tanpa pasukan atau spell tidak masuk akal.'
      using errcode = '22023';
  end if;
  -- Serangan spell-saja (mis. Petir) sah selama spells_used > 0.
  if p_destruction > 0 and p_duration_sec < 5 then
    raise exception 'pvp_invalid_result: Serangan terlalu singkat untuk kehancuran sebesar itu.'
      using errcode = '22023';
  end if;
  -- Menyerah dini (0% dan durasi <5 detik) diterima.

  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_submit', 60, interval '1 hour'
  );

  -- Bintang dihitung server.
  v_stars := (case when p_destruction >= 50 then 1 else 0 end)
    + (case when coalesce(p_townhall_destroyed, false) then 1 else 0 end)
    + (case when p_destruction >= 100 then 1 else 0 end);

  -- B5: urutan kunci kanonik setelah match: defenses, lalu ratings,
  -- lalu abuse_state; masing-masing urut user_id. Expire memakai
  -- skip locked sehingga tidak ikut antre kunci ini.
  v_first_id := least(v_user_id, v_match.defender_id);
  v_second_id := greatest(v_user_id, v_match.defender_id);
  perform 1 from public.pvp_defenses as d
  where d.user_id in (v_user_id, v_match.defender_id)
  order by d.user_id
  for update;
  insert into public.pvp_ratings (user_id, trophies)
  values (v_first_id, 0), (v_second_id, 0)
  on conflict (user_id) do nothing;
  perform 1 from public.pvp_ratings as r
  where r.user_id in (v_user_id, v_match.defender_id)
  order by r.user_id
  for update;
  if v_first_id = v_user_id then
    v_atk_abuse := private.pvp_abuse_ensure(v_first_id, true);
    v_def_abuse := private.pvp_abuse_ensure(v_second_id, true);
  else
    v_def_abuse := private.pvp_abuse_ensure(v_first_id, true);
    v_atk_abuse := private.pvp_abuse_ensure(v_second_id, true);
  end if;

  -- Loot dicetak sistem dari pool snapshot, cap 600/jenis dan
  -- cap cetak harian 3000/jenis per attacker. Counter abuse persisten
  -- dipakai (max dengan hitungan match) supaya delete/recreate tidak
  -- mereset cap harian.
  select coalesce(sum(m.loot_gold), 0)::integer,
         coalesce(sum(m.loot_elixir), 0)::integer,
         coalesce(sum(m.attacker_trophy_delta), 0)::integer
  into v_loot_gold_today, v_loot_elixir_today, v_atk_net_today
  from public.pvp_matches as m
  where m.attacker_id = v_user_id and m.status = 'completed'
    and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today;
  v_loot_gold_today := greatest(v_loot_gold_today, v_atk_abuse.loot_gold);
  v_loot_elixir_today := greatest(v_loot_elixir_today, v_atk_abuse.loot_elixir);
  v_atk_net_today := greatest(v_atk_net_today, v_atk_abuse.trophy_net);

  v_loot_gold := least(
    600,
    floor(v_match.loot_gold_pool * p_destruction / 100.0)::integer,
    greatest(0, 3000 - v_loot_gold_today)
  );
  v_loot_elixir := least(
    600,
    floor(v_match.loot_elixir_pool * p_destruction / 100.0)::integer,
    greatest(0, 3000 - v_loot_elixir_today)
  );

  -- Trofi saat ini untuk menerapkan delta; taruhan (stake) dari
  -- trofi SAAT MATCH dibuat, bukan saat submit (anti farming stake
  -- dengan mengubah rating di antara reservasi dan submit).
  select r.trophies into v_atk_trophies
  from public.pvp_ratings as r where r.user_id = v_user_id;
  select r.trophies into v_def_trophies
  from public.pvp_ratings as r where r.user_id = v_match.defender_id;
  v_atk_trophies := coalesce(v_atk_trophies, 0);
  v_def_trophies := coalesce(v_def_trophies, 0);
  v_stake := private.pvp_stake(
    v_match.attacker_trophies_at_match,
    v_match.defender_trophies_at_match);

  if v_stars > 0 then
    v_atk_delta := greatest(4, round(v_stake * v_stars / 3.0)::integer);
    -- Cap kenaikan bersih attacker +150/hari.
    if v_atk_net_today + v_atk_delta > 150 then
      v_atk_delta := greatest(0, 150 - v_atk_net_today);
    end if;
    v_def_delta := -floor(v_atk_delta * 0.7)::integer;

    -- Cap kerugian defender: maks -60/hari dan maks 5 kekalahan
    -- terkredit per hari (counter abuse persisten); selebihnya
    -- defender tidak kehilangan trofi.
    select coalesce(sum(m.defender_trophy_delta), 0)::integer,
           count(*) filter (where m.defender_trophy_delta < 0)::integer,
           coalesce(sum(greatest(m.defender_trophy_delta, 0)), 0)::integer
    into v_def_loss_sum_today, v_def_credited_losses_today, v_def_gain_today
    from public.pvp_matches as m
    where m.defender_id = v_match.defender_id and m.status = 'completed'
      and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today;
    v_def_loss_sum_today := least(
      v_def_loss_sum_today, -v_def_abuse.defender_trophy_loss);
    v_def_credited_losses_today := greatest(
      v_def_credited_losses_today, v_def_abuse.defender_losses);
    v_def_gain_today := greatest(
      v_def_gain_today, v_def_abuse.defender_trophy_gain);

    if v_def_credited_losses_today >= 5 then
      v_def_delta := 0;
    else
      v_def_delta := greatest(v_def_delta, -60 - v_def_loss_sum_today, -v_def_trophies);
    end if;
  else
    v_atk_delta := -greatest(4, least(16, round(v_stake / 2.0)::integer));
    v_atk_delta := -least(abs(v_atk_delta), v_atk_trophies);
    v_def_delta := floor(abs(v_atk_delta) / 2.0)::integer;
    -- Cap kenaikan trofi defender +60/hari (anti farming akun pasangan
    -- yang sengaja kalah berulang).
    select coalesce(sum(greatest(m.defender_trophy_delta, 0)), 0)::integer
    into v_def_gain_today
    from public.pvp_matches as m
    where m.defender_id = v_match.defender_id and m.status = 'completed'
      and (m.completed_at at time zone 'Asia/Jakarta')::date = v_today;
    v_def_gain_today := greatest(
      v_def_gain_today, v_def_abuse.defender_trophy_gain);
    v_def_delta := least(v_def_delta, greatest(0, 60 - v_def_gain_today));
  end if;

  -- Shield defender (pertahanan + abuse state disinkronkan).
  if p_destruction >= 90 then
    v_shield_hours := 12;
  elsif v_stars >= 1 or p_destruction >= 40 then
    v_shield_hours := 8;
  end if;

  select d.shield_until into v_def_shield_until
  from public.pvp_defenses as d where d.user_id = v_match.defender_id;
  v_def_shield_until := nullif(greatest(
    coalesce(v_def_shield_until, '-infinity'::timestamptz),
    coalesce(v_def_abuse.shield_until, '-infinity'::timestamptz),
    case when v_shield_hours > 0
         then now() + make_interval(hours => v_shield_hours)
         else '-infinity'::timestamptz end
  ), '-infinity'::timestamptz);
  update public.pvp_defenses as d
  set shield_until = v_def_shield_until, updated_at = now()
  where d.user_id = v_match.defender_id;

  -- Menyerang memotong shield sendiri 3 jam (dua tempat disinkronkan).
  select d.shield_until into v_own_shield_until
  from public.pvp_defenses as d where d.user_id = v_user_id;
  v_own_shield_until := nullif(greatest(
    coalesce(v_own_shield_until, '-infinity'::timestamptz),
    coalesce(v_atk_abuse.shield_until, '-infinity'::timestamptz)
  ), '-infinity'::timestamptz);
  if v_own_shield_until is not null and v_own_shield_until > now() then
    v_own_shield_until := greatest(
      now(), v_own_shield_until - interval '3 hours');
  end if;
  update public.pvp_defenses as d
  set shield_until = v_own_shield_until, updated_at = now()
  where d.user_id = v_user_id;

  -- Counter abuse kedua pihak (persisten lintas delete/recreate).
  update private.pvp_abuse_state as a
  set attacks = a.attacks + 1,
      loot_gold = greatest(a.loot_gold, v_loot_gold_today) + v_loot_gold,
      loot_elixir = greatest(a.loot_elixir, v_loot_elixir_today) + v_loot_elixir,
      trophy_net = greatest(a.trophy_net, v_atk_net_today) + v_atk_delta,
      shield_until = v_own_shield_until,
      updated_at = now()
  where a.user_id = v_user_id;
  update private.pvp_abuse_state as a
  set defender_trophy_gain = greatest(a.defender_trophy_gain, v_def_gain_today)
        + greatest(v_def_delta, 0),
      defender_trophy_loss = a.defender_trophy_loss
        + greatest(-v_def_delta, 0),
      defender_losses = a.defender_losses
        + (case when v_def_delta < 0 then 1 else 0 end),
      shield_until = v_def_shield_until,
      updated_at = now()
  where a.user_id = v_match.defender_id;

  -- Rating kedua pihak (baris sudah dibuat + dikunci di atas).
  update public.pvp_ratings as r
  set trophies = greatest(0, r.trophies + v_atk_delta),
      attacks = r.attacks + 1,
      wins = r.wins + (case when v_stars > 0 then 1 else 0 end),
      losses = r.losses + (case when v_stars > 0 then 0 else 1 end),
      updated_at = now()
  where r.user_id = v_user_id;

  update public.pvp_ratings as r
  set trophies = greatest(0, r.trophies + v_def_delta),
      defenses = r.defenses + 1,
      wins = r.wins + (case when v_stars > 0 then 0 else 1 end),
      losses = r.losses + (case when v_stars > 0 then 1 else 0 end),
      updated_at = now()
  where r.user_id = v_match.defender_id;

  v_result := jsonb_build_object(
    'status', 'completed',
    'already_submitted', false,
    'match_id', v_match.id,
    'stars', v_stars,
    'destruction', p_destruction,
    'townhall_destroyed', coalesce(p_townhall_destroyed, false),
    'loot_gold', v_loot_gold,
    'loot_elixir', v_loot_elixir,
    'attacker_trophy_delta', v_atk_delta,
    'defender_trophy_delta', v_def_delta,
    'attacker_trophies_after', greatest(0, v_atk_trophies + v_atk_delta),
    'defender_trophies_after', greatest(0, v_def_trophies + v_def_delta),
    'defender_shield_until', v_def_shield_until,
    'own_shield_until', v_own_shield_until,
    'completed_at', now()
  );

  update public.pvp_matches as m
  set status = 'completed',
      completed_at = now(),
      destruction = p_destruction,
      townhall_destroyed = coalesce(p_townhall_destroyed, false),
      stars = v_stars,
      troops_used = v_troops,
      spells_used = v_spells,
      duration_sec = p_duration_sec,
      loot_gold = v_loot_gold,
      loot_elixir = v_loot_elixir,
      attacker_trophy_delta = v_atk_delta,
      defender_trophy_delta = v_def_delta,
      defender_shield_until = v_def_shield_until,
      result_payload = v_result,
      updated_at = now()
      -- token_hash dipertahankan untuk verifikasi replay idempotent.
  where m.id = v_match.id;

  perform private.pvp_write_pair_tombstone(
    v_match.attacker_id, v_match.defender_id, 'completed', now());

  return v_result;
end;
$$;

-- ---------------------------------------------------------------------------
-- 9. RPC get_pvp_battle_log(p_limit): riwayat serangan + pertahanan.
-- ---------------------------------------------------------------------------

create or replace function public.get_pvp_battle_log(p_limit integer default 20)
returns jsonb
language plpgsql
security definer
set search_path = private, public
as $$
declare
  v_user_id uuid := private.pvp_require_eligible();
  v_limit integer := greatest(1, least(50, coalesce(p_limit, 20)));
  v_items jsonb;
begin
  perform private.consume_online_rate_limit(
    v_user_id, 'pvp_read', 120, interval '1 hour'
  );
  perform private.pvp_expire_reservations();

  select coalesce(jsonb_agg(item order by completed_at desc), '[]'::jsonb)
  into v_items
  from (
    select
      m.completed_at,
      jsonb_build_object(
        'match_id', m.id,
        'role', case when m.attacker_id = v_user_id then 'attack' else 'defense' end,
        'opponent_username', case
          when m.attacker_id = v_user_id then coalesce(m.defender_username, 'Pemain')
          else coalesce(m.attacker_username, 'Pemain')
        end,
        'opponent_avatar_id', case
          when m.attacker_id = v_user_id then m.defender_avatar_id
          else pa.avatar_id
        end,
        'is_revenge', m.is_revenge,
        'can_revenge', (
          m.defender_id = v_user_id
          and m.is_revenge = false
          and m.completed_at > now() - interval '7 days'
          and not exists (
            select 1 from public.pvp_matches as r
            where r.revenge_of = m.id
              and r.status in ('reserved', 'completed')
          )
        ),
        'stars', m.stars,
        'destruction', m.destruction,
        'townhall_destroyed', m.townhall_destroyed,
        'loot_gold', m.loot_gold,
        'loot_elixir', m.loot_elixir,
        'trophy_delta', case
          when m.attacker_id = v_user_id then m.attacker_trophy_delta
          else m.defender_trophy_delta
        end,
        'completed_at', m.completed_at
      ) as item
    from public.pvp_matches as m
    left join public.profiles as pa on pa.id = m.attacker_id
    where m.status = 'completed'
      and (m.attacker_id = v_user_id or m.defender_id = v_user_id)
    order by m.completed_at desc
    limit v_limit
  ) as s;

  return jsonb_build_object('items', v_items, 'server_time', now());
end;
$$;

-- ---------------------------------------------------------------------------
-- 10. delete_my_online_data: versi hardening + hapus data PvP milik sendiri.
--     Match yang melibatkan pemanggil (dua arah) ikut dihapus; akun Auth
--     tetap tidak dihapus (sama seperti sebelumnya).
--     private.pvp_abuse_state dan private.pvp_pair_cooldowns SENGAJA
--     dipertahankan: cap harian, shield, rating_seeded, dan cooldown
--     pasangan tidak bisa direset dengan hapus data + buat ulang.
-- ---------------------------------------------------------------------------

create or replace function public.delete_my_online_data(
  p_confirmation text
)
returns jsonb
language plpgsql
security definer
set search_path = private, public, extensions
as $$
declare
  v_user_id uuid := auth.uid();
  v_profiles integer := 0;
  v_saves integer := 0;
  v_stats integer := 0;
  v_imports integer := 0;
  v_pvp_matches integer := 0;
  v_pvp_defenses integer := 0;
  v_pvp_ratings integer := 0;
begin
  if v_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  if p_confirmation is distinct from 'HAPUS DATA ONLINE' then
    raise exception
      'delete_confirmation_required: Ketik HAPUS DATA ONLINE untuk mengonfirmasi.'
      using errcode = '22023';
  end if;

  perform private.lock_online_user(v_user_id);
  perform private.consume_online_rate_limit(
    v_user_id, 'delete_online_data', 3, interval '1 day'
  );

  -- Urutan kunci selaras submit/publish: match (urut id, seperti
  -- submit/cancel yang mengunci match dulu) -> tombstone -> defense
  -- -> rating -> abuse_state. Abuse SENGAJA dikunci terakhir supaya
  -- delete tidak deadlock melawan submit yang memegang
  -- defense/rating lalu menunggu abuse_state.
  perform 1 from public.pvp_matches as m
  where m.attacker_id = v_user_id or m.defender_id = v_user_id
  order by m.id
  for update;

  -- Tombstone semua match yang akan dihapus (reservasi aktif dianggap
  -- cancelled sekarang). Per pasangan dipilih expiry TERLAMA dan
  -- konflik hanya menimpa bila expiry lebih lama: cancelled/expired
  -- yang lebih baru tidak menurunkan cooldown completed 24 jam.
  insert into private.pvp_pair_cooldowns (pair_hash, last_at, last_status)
  select distinct on (t.pair_hash) t.pair_hash, t.last_at, t.last_status
  from (
    select private.pvp_pair_hash(m.attacker_id, m.defender_id) as pair_hash,
           case when m.status = 'reserved' then now()
                else coalesce(m.completed_at, m.updated_at, m.created_at) end
             as last_at,
           case when m.status = 'reserved' then 'cancelled' else m.status end
             as last_status
    from public.pvp_matches as m
    where m.attacker_id = v_user_id or m.defender_id = v_user_id
  ) as t
  order by t.pair_hash,
           private.pvp_pair_expiry(t.last_status, t.last_at) desc
  on conflict (pair_hash) do update
    set last_at = excluded.last_at, last_status = excluded.last_status
    where private.pvp_pair_expiry(excluded.last_status, excluded.last_at)
        > private.pvp_pair_expiry(
            private.pvp_pair_cooldowns.last_status,
            private.pvp_pair_cooldowns.last_at);

  perform 1 from public.pvp_defenses as d
  where d.user_id = v_user_id
  for update;
  perform 1 from public.pvp_ratings as r
  where r.user_id = v_user_id
  for update;
  perform private.pvp_abuse_ensure(v_user_id, true);
  update private.pvp_abuse_state as a
  set last_delete_at = now(), updated_at = now()
  where a.user_id = v_user_id;

  delete from public.pvp_matches
  where attacker_id = v_user_id or defender_id = v_user_id;
  get diagnostics v_pvp_matches = row_count;

  delete from public.pvp_defenses where user_id = v_user_id;
  get diagnostics v_pvp_defenses = row_count;

  delete from public.pvp_ratings where user_id = v_user_id;
  get diagnostics v_pvp_ratings = row_count;

  delete from public.save_imports where user_id = v_user_id;
  get diagnostics v_imports = row_count;

  delete from public.player_stats where user_id = v_user_id;
  get diagnostics v_stats = row_count;

  delete from public.player_saves where user_id = v_user_id;
  get diagnostics v_saves = row_count;

  delete from public.profiles where id = v_user_id;
  get diagnostics v_profiles = row_count;

  delete from private.online_rate_limit_events
  where user_id = v_user_id
    and action <> 'delete_online_data';

  return jsonb_build_object(
    'deleted', true,
    'profiles_deleted', v_profiles,
    'player_saves_deleted', v_saves,
    'player_stats_deleted', v_stats,
    'save_imports_deleted', v_imports,
    'pvp_matches_deleted', v_pvp_matches,
    'pvp_defenses_deleted', v_pvp_defenses,
    'pvp_ratings_deleted', v_pvp_ratings,
    'pvp_abuse_state_retained', true,
    'auth_user_deleted', false,
    'message',
      'Data online Desa Kakang sudah dihapus. Akun Auth/email masih ada; keluar online dari perangkat ini.'
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- 11. Grants RPC: hanya authenticated. Helper privat tidak bisa dipanggil.
-- ---------------------------------------------------------------------------

revoke all on function public.publish_pvp_defense(boolean)
  from public, anon, authenticated;
revoke all on function public.get_my_pvp_status()
  from public, anon, authenticated;
revoke all on function public.find_pvp_match(uuid)
  from public, anon, authenticated;
revoke all on function public.cancel_pvp_match(uuid)
  from public, anon, authenticated;
revoke all on function public.submit_pvp_result(uuid, text, integer, boolean, jsonb, integer, jsonb)
  from public, anon, authenticated;
revoke all on function public.get_pvp_battle_log(integer)
  from public, anon, authenticated;
revoke all on function public.delete_my_online_data(text)
  from public, anon, authenticated;

grant execute on function public.publish_pvp_defense(boolean) to authenticated;
grant execute on function public.get_my_pvp_status() to authenticated;
grant execute on function public.find_pvp_match(uuid) to authenticated;
grant execute on function public.cancel_pvp_match(uuid) to authenticated;
grant execute on function public.submit_pvp_result(uuid, text, integer, boolean, jsonb, integer, jsonb) to authenticated;
grant execute on function public.get_pvp_battle_log(integer) to authenticated;
grant execute on function public.delete_my_online_data(text) to authenticated;

commit;

-- ============================================================================
-- QUERY VERIFIKASI (jalankan terpisah setelah commit; semua dikomentari)
-- ============================================================================
--
-- 1. RLS aktif di tabel PvP (hasil: true, true, true).
-- select tablename, rowsecurity from pg_tables
-- where (schemaname = 'public'
--   and tablename in ('pvp_defenses', 'pvp_ratings', 'pvp_matches'))
--   or (schemaname = 'private'
--   and tablename in ('pvp_abuse_state', 'pvp_pair_cooldowns'))
-- order by schemaname, tablename;
--
-- 2. Client tidak punya akses tabel PvP sama sekali (semua false),
--    dan tidak ada policy client (0 baris).
-- select
--   has_table_privilege('anon', 'public.pvp_defenses', 'select') as anon_def,
--   has_table_privilege('authenticated', 'public.pvp_defenses', 'select') as auth_def,
--   has_table_privilege('authenticated', 'public.pvp_ratings', 'select') as auth_rat,
--   has_table_privilege('authenticated', 'public.pvp_matches', 'select') as auth_match,
--   has_table_privilege('authenticated', 'public.pvp_matches', 'insert') as auth_match_ins,
--   has_table_privilege('authenticated', 'public.pvp_matches', 'update') as auth_match_upd;
-- select schemaname, tablename, policyname from pg_policies
-- where (schemaname = 'public'
--   and tablename in ('pvp_defenses', 'pvp_ratings', 'pvp_matches'))
--   or (schemaname = 'private'
--   and tablename in ('pvp_abuse_state', 'pvp_pair_cooldowns'));
--
-- 3. Execute RPC PvP hanya authenticated (anon false, authenticated true).
-- select
--   has_function_privilege('anon', 'public.publish_pvp_defense(boolean)', 'execute') as anon_pub,
--   has_function_privilege('authenticated', 'public.publish_pvp_defense(boolean)', 'execute') as auth_pub,
--   has_function_privilege('anon', 'public.find_pvp_match(uuid)', 'execute') as anon_find,
--   has_function_privilege('authenticated', 'public.find_pvp_match(uuid)', 'execute') as auth_find,
--   has_function_privilege('anon', 'public.submit_pvp_result(uuid,text,integer,boolean,jsonb,integer,jsonb)', 'execute') as anon_sub,
--   has_function_privilege('authenticated', 'public.submit_pvp_result(uuid,text,integer,boolean,jsonb,integer,jsonb)', 'execute') as auth_sub;
--
-- 4. Index reservasi unik + balas dendam ada.
-- select indexname from pg_indexes
-- where schemaname = 'public' and tablename = 'pvp_matches'
-- order by indexname;
--
-- 5. Pool PvP saat ini (dashboard saja): pertahanan aktif, shield, trofi.
-- select p.username, d.active, d.defense_power, d.building_count,
--        d.shield_until, d.published_at, r.trophies
-- from public.pvp_defenses as d
-- join public.profiles as p on p.id = d.user_id
-- left join public.pvp_ratings as r on r.user_id = d.user_id
-- order by d.published_at desc;
--
-- 6. Match terakhir (dashboard saja; token_hash tidak ditampilkan).
-- select m.created_at, m.status, m.is_revenge,
--        m.attacker_username, m.defender_username,
--        m.destruction, m.stars, m.loot_gold, m.loot_elixir,
--        m.attacker_trophy_delta, m.defender_trophy_delta, m.completed_at
-- from public.pvp_matches as m
-- order by m.created_at desc limit 20;
