-- Desa Kakang — hardening keamanan publik Supabase
-- Jalankan SEKALI di SQL Editor setelah schema.sql, pada project desa-kakang.
-- File ini idempotent sebisa mungkin dan TIDAK berisi secret apa pun.
--
-- Yang diubah:
-- 1. Rate limit per user untuk RPC cloud save, impor Save Code, statistik,
--    dan hapus data online.
-- 2. Batas lonjakan statistik leaderboard casual.
-- 3. Username terlarang untuk mengurangi impersonasi admin/official.
-- 4. profiles/player_stats tidak lagi bisa dibaca langsung oleh publik;
--    publik hanya membaca view public_leaderboard berisi kolom aman.
-- 5. RPC delete_my_online_data untuk menghapus data game milik sendiri.
--    Fungsi ini TIDAK menghapus auth.users; penghapusan akun Auth penuh
--    membutuhkan Edge Function/server dengan secret/service-role key.
--
-- Catatan kompatibilitas client saat ini:
-- - Simpan ke Cloud manual: maksimal 12 panggilan RPC per 5 menit/user.
-- - Impor Save Code: maksimal 5 panggilan RPC per jam/user.
-- - Kirim Statistik: maksimal 6 panggilan RPC per 5 menit/user.
-- - Error rate limit diawali "rate_limited_" agar client bisa
--   menerjemahkannya menjadi pesan tunggu yang ramah.

begin;

-- ---------------------------------------------------------------------------
-- Schema privat untuk rate limit. Schema ini tidak diberi grant ke anon
-- atau authenticated, jadi tabelnya tidak diekspos lewat Data API.
-- ---------------------------------------------------------------------------

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table if not exists private.online_rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  action text not null,
  created_at timestamptz not null default now(),

  constraint online_rate_limit_events_action_check check (
    action in ('save', 'import', 'stats', 'delete_online_data')
  )
);

alter table private.online_rate_limit_events enable row level security;
revoke all on table private.online_rate_limit_events
  from public, anon, authenticated;

create index if not exists online_rate_limit_events_user_action_time_idx
  on private.online_rate_limit_events (user_id, action, created_at desc);

comment on table private.online_rate_limit_events is
  'Catatan rate limit RPC Desa Kakang. Bukan data publik; dibersihkan oportunistik setelah 7 hari.';

create or replace function private.lock_online_user(p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = private, public, pg_temp
as $$
begin
  if p_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  -- Serialisasi penulisan online per user agar save/import/stats/delete
  -- tidak saling balapan dalam transaksi yang berbeda.
  perform pg_advisory_xact_lock(
    hashtextextended('desa-kakang-online:' || p_user_id::text, 0)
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
set search_path = private, public, pg_temp
as $$
declare
  v_count integer;
  v_oldest timestamptz;
  v_retry_seconds integer;
begin
  if p_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  if p_action not in ('save', 'import', 'stats', 'delete_online_data')
     or p_max_events is null or p_max_events <= 0
     or p_window is null or p_window <= interval '0 seconds' then
    raise exception 'invalid_rate_limit_config' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(
    hashtextextended(
      'desa-kakang-rate:' || p_user_id::text || ':' || p_action,
      0
    )
  );

  -- Pembersihan oportunistik. Baris yang lebih tua dari 7 hari tidak lagi
  -- dibutuhkan untuk rate limit dan tidak perlu disimpan lebih lama.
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
      p_action,
      v_retry_seconds
      using errcode = 'P0001';
  end if;

  insert into private.online_rate_limit_events (user_id, action)
  values (p_user_id, p_action);
end;
$$;

revoke all on function private.lock_online_user(uuid)
  from public, anon, authenticated;
revoke all on function private.consume_online_rate_limit(uuid, text, integer, interval)
  from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Constraint dan index tambahan.
-- Constraint baru memakai NOT VALID agar hardening tidak gagal hanya karena
-- ada baris lama di luar batas. Constraint tetap berlaku untuk insert/update
-- berikutnya. Setelah data lama dibersihkan, admin dapat memvalidasinya.
-- ---------------------------------------------------------------------------

do $$
begin
  if not exists (
    select 1
    from pg_constraint
    where conname = 'player_stats_trophies_upper_bound'
      and conrelid = 'public.player_stats'::regclass
  ) then
    alter table public.player_stats
      add constraint player_stats_trophies_upper_bound
      check (trophies <= 100000) not valid;
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'player_stats_wins_upper_bound'
      and conrelid = 'public.player_stats'::regclass
  ) then
    alter table public.player_stats
      add constraint player_stats_wins_upper_bound
      check (wins <= 10000) not valid;
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'player_stats_losses_upper_bound'
      and conrelid = 'public.player_stats'::regclass
  ) then
    alter table public.player_stats
      add constraint player_stats_losses_upper_bound
      check (losses <= 10000) not valid;
  end if;

  if not exists (
    select 1
    from pg_constraint
    where conname = 'player_saves_save_version_upper_bound'
      and conrelid = 'public.player_saves'::regclass
  ) then
    alter table public.player_saves
      add constraint player_saves_save_version_upper_bound
      check (save_version <= 100) not valid;
  end if;
end;
$$;

create index if not exists profiles_created_at_idx
  on public.profiles (created_at desc);

create index if not exists player_saves_server_updated_at_idx
  on public.player_saves (server_updated_at desc);

create index if not exists player_stats_updated_at_idx
  on public.player_stats (updated_at desc);

-- ---------------------------------------------------------------------------
-- Username terlarang / anti-impersonasi.
-- Pemeriksaan memakai username yang dinormalisasi tanpa ., -, dan _.
-- Contoh yang ditolak: admin, admin123, pemain_official, supabase,
-- desa_kakang, kakang-arif, moderator_desa.
-- Username lama yang sudah terlanjur memakai kata terlarang tidak diblokir
-- selama username-nya tidak diubah (grandfathered), agar hardening ini
-- tidak mengunci pemain sah yang sudah ada. Admin tetap harus meninjau
-- akun lama yang benar-benar melakukan impersonasi.
-- ---------------------------------------------------------------------------

create or replace function public.reject_reserved_username()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_normalized text := regexp_replace(
    lower(new.username::text),
    '[^a-z0-9]',
    '',
    'g'
  );
  v_reserved text;
begin
  if tg_op = 'UPDATE' and new.username = old.username then
    return new;
  end if;

  foreach v_reserved in array array[
    'admin',
    'administrator',
    'supabase',
    'desakakang',
    'kakangarif',
    'official',
    'support',
    'moderator',
    'staff',
    'system',
    'root',
    'owner',
    'developer',
    'justinviber'
  ]
  loop
    if v_normalized = v_reserved
       or v_normalized like v_reserved || '%'
       or v_normalized like '%' || v_reserved then
      raise exception
        'username_reserved: Username itu dicadangkan untuk tim Desa Kakang. Pilih username lain ya.'
        using errcode = '23514';
    end if;
  end loop;

  return new;
end;
$$;

drop trigger if exists profiles_reject_reserved_username on public.profiles;
create trigger profiles_reject_reserved_username
before insert or update of username on public.profiles
for each row execute function public.reject_reserved_username();

revoke all on function public.reject_reserved_username()
  from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- Perketat pembacaan publik.
--
-- Sebelumnya anon/authenticated bisa select langsung profiles dan
-- player_stats. Client saat ini hanya membutuhkan:
-- - profil milik sendiri, dan
-- - view public_leaderboard.
-- Karena itu select langsung tabel dibatasi ke pemiliknya. View leaderboard
-- sengaja security_invoker=false (security definer view) agar publik tetap
-- bisa membaca kolom aman yang dipilih view tanpa mendapat akses ke tabel
-- dasar. View ini tidak menerima parameter dan tidak mengekspos email,
-- PIN, password, atau save_data.
-- ---------------------------------------------------------------------------

alter table public.profiles enable row level security;
alter table public.player_saves enable row level security;
alter table public.player_stats enable row level security;
alter table public.save_imports enable row level security;

revoke all on table public.profiles from public, anon, authenticated;
revoke all on table public.player_saves from public, anon, authenticated;
revoke all on table public.player_stats from public, anon, authenticated;
revoke all on table public.save_imports from public, anon, authenticated;

grant select on table public.profiles to authenticated;
grant insert (id, username, display_name, avatar_id, frame_id, hero_id)
  on table public.profiles to authenticated;
grant update (username, display_name, avatar_id, frame_id, hero_id)
  on table public.profiles to authenticated;

grant select on table public.player_saves to authenticated;
grant select on table public.player_stats to authenticated;
grant select on table public.save_imports to authenticated;

drop policy if exists profiles_select_public on public.profiles;
drop policy if exists profiles_select_own on public.profiles;
create policy profiles_select_own
on public.profiles
for select
to authenticated
using ((select auth.uid()) = id);

drop policy if exists profiles_insert_own on public.profiles;
create policy profiles_insert_own
on public.profiles
for insert
to authenticated
with check ((select auth.uid()) = id);

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own
on public.profiles
for update
to authenticated
using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

drop policy if exists player_saves_select_own on public.player_saves;
create policy player_saves_select_own
on public.player_saves
for select
to authenticated
using ((select auth.uid()) = user_id);

drop policy if exists player_stats_select_public on public.player_stats;
drop policy if exists player_stats_select_own on public.player_stats;
create policy player_stats_select_own
on public.player_stats
for select
to authenticated
using ((select auth.uid()) = user_id);

drop policy if exists save_imports_select_own on public.save_imports;
create policy save_imports_select_own
on public.save_imports
for select
to authenticated
using ((select auth.uid()) = user_id);

create or replace view public.public_leaderboard
with (security_invoker = false)
as
select
  p.id as user_id,
  p.username,
  p.display_name,
  p.avatar_id,
  p.frame_id,
  p.hero_id,
  s.trophies,
  s.league,
  s.wins,
  s.losses,
  s.verified,
  s.updated_at
from public.profiles as p
join public.player_stats as s
  on s.user_id = p.id;

revoke all on table public.public_leaderboard from public, anon, authenticated;
grant select on table public.public_leaderboard to anon, authenticated;

comment on view public.public_leaderboard is
  'Leaderboard publik Desa Kakang. Security-definer view yang disengaja: hanya kolom profil/statistik aman; tanpa email dan tanpa save_data. Tabel dasar tidak bisa dibaca publik secara langsung.';

-- ---------------------------------------------------------------------------
-- RPC cloud save: sama seperti schema.sql, ditambah lock + rate limit.
-- ---------------------------------------------------------------------------

create or replace function public.upsert_player_save(
  p_save_version integer,
  p_save_data jsonb,
  p_expected_revision bigint default null,
  p_client_updated_at timestamptz default now()
)
returns table (
  revision bigint,
  server_updated_at timestamptz
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
#variable_conflict use_column
declare
  v_user_id uuid := auth.uid();
  v_revision bigint;
  v_server_updated_at timestamptz;
begin
  if v_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  perform private.lock_online_user(v_user_id);
  perform private.consume_online_rate_limit(
    v_user_id,
    'save',
    12,
    interval '5 minutes'
  );

  if p_save_version is null or p_save_version <= 0 or p_save_version > 100 then
    raise exception 'invalid_save_version' using errcode = '22023';
  end if;

  if p_save_data is null or jsonb_typeof(p_save_data) <> 'object' then
    raise exception 'invalid_save_data' using errcode = '22023';
  end if;

  if octet_length(p_save_data::text) > 1048576 then
    raise exception 'save_data_too_large' using errcode = '22023';
  end if;

  if p_expected_revision is not null and p_expected_revision < 0 then
    raise exception 'invalid_expected_revision' using errcode = '22023';
  end if;

  if p_expected_revision is null then
    insert into public.player_saves as ps (
      user_id,
      save_version,
      save_data,
      revision,
      client_updated_at
    )
    values (
      v_user_id,
      p_save_version,
      p_save_data,
      1,
      p_client_updated_at
    )
    on conflict (user_id) do update
    set
      save_version = excluded.save_version,
      save_data = excluded.save_data,
      revision = ps.revision + 1,
      client_updated_at = excluded.client_updated_at
    returning ps.revision, ps.server_updated_at
    into v_revision, v_server_updated_at;

  elsif p_expected_revision = 0 then
    insert into public.player_saves as ps (
      user_id,
      save_version,
      save_data,
      revision,
      client_updated_at
    )
    values (
      v_user_id,
      p_save_version,
      p_save_data,
      1,
      p_client_updated_at
    )
    on conflict (user_id) do nothing
    returning ps.revision, ps.server_updated_at
    into v_revision, v_server_updated_at;

    if v_revision is null then
      raise exception 'save_revision_conflict' using errcode = '40001';
    end if;

  else
    update public.player_saves as ps
    set
      save_version = p_save_version,
      save_data = p_save_data,
      revision = ps.revision + 1,
      client_updated_at = p_client_updated_at
    where ps.user_id = v_user_id
      and ps.revision = p_expected_revision
    returning ps.revision, ps.server_updated_at
    into v_revision, v_server_updated_at;

    if v_revision is null then
      raise exception 'save_revision_conflict' using errcode = '40001';
    end if;
  end if;

  return query select v_revision, v_server_updated_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- RPC impor Save Code: sama seperti schema.sql, ditambah lock + rate limit.
-- ---------------------------------------------------------------------------

create or replace function public.import_player_save(
  p_import_hash text,
  p_save_version integer,
  p_save_data jsonb,
  p_client_updated_at timestamptz default now()
)
returns table (
  imported boolean,
  revision bigint,
  server_updated_at timestamptz
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
#variable_conflict use_column
declare
  v_user_id uuid := auth.uid();
  v_revision bigint;
  v_server_updated_at timestamptz;
begin
  if v_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  perform private.lock_online_user(v_user_id);
  perform private.consume_online_rate_limit(
    v_user_id,
    'import',
    5,
    interval '1 hour'
  );

  if p_import_hash is null
     or p_import_hash !~ '^[A-Fa-f0-9]{32,128}$' then
    raise exception 'invalid_import_hash' using errcode = '22023';
  end if;

  if p_save_version is null or p_save_version <= 0 or p_save_version > 100 then
    raise exception 'invalid_save_version' using errcode = '22023';
  end if;

  if p_save_data is null or jsonb_typeof(p_save_data) <> 'object' then
    raise exception 'invalid_save_data' using errcode = '22023';
  end if;

  if octet_length(p_save_data::text) > 1048576 then
    raise exception 'save_data_too_large' using errcode = '22023';
  end if;

  begin
    insert into public.save_imports (user_id, import_hash)
    values (v_user_id, lower(p_import_hash));
  exception
    when unique_violation then
      select ps.revision, ps.server_updated_at
      into v_revision, v_server_updated_at
      from public.player_saves as ps
      where ps.user_id = v_user_id;

      return query select false, v_revision, v_server_updated_at;
      return;
  end;

  insert into public.player_saves as ps (
    user_id,
    save_version,
    save_data,
    revision,
    client_updated_at
  )
  values (
    v_user_id,
    p_save_version,
    p_save_data,
    1,
    p_client_updated_at
  )
  on conflict (user_id) do update
  set
    save_version = excluded.save_version,
    save_data = excluded.save_data,
    revision = ps.revision + 1,
    client_updated_at = excluded.client_updated_at
  returning ps.revision, ps.server_updated_at
  into v_revision, v_server_updated_at;

  return query select true, v_revision, v_server_updated_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- RPC statistik leaderboard casual dengan rate limit dan batas lonjakan.
--
-- Aturan:
-- - Guest anonymous tetap ditolak.
-- - Liga harus cocok dengan ambang trofi client saat ini.
-- - Insert pertama dibatasi sanity cap yang lebih rendah dari MVP awal.
-- - Update berikutnya: trofi tidak boleh berubah lebih dari 500 poin
--   dalam satu panggilan; total menang/kalah tidak boleh turun dan tidak
--   boleh naik lebih dari 50 dalam satu panggilan.
-- Ini memperlambat manipulasi, bukan anti-cheat penuh. Pemain yang sudah
-- lama bermain lokal dapat mengirim statistik pertamanya sebagai baseline.
-- ---------------------------------------------------------------------------

create or replace function public.upsert_player_stats(
  p_trophies integer,
  p_league text default null,
  p_wins integer default 0,
  p_losses integer default 0
)
returns table (
  user_id uuid,
  trophies integer,
  league text,
  wins integer,
  losses integer,
  verified boolean,
  updated_at timestamptz
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
#variable_conflict use_column
declare
  v_user_id uuid := auth.uid();
  v_is_anonymous boolean :=
    coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false);
  v_expected_league text;
  v_old_trophies integer;
  v_old_wins integer;
  v_old_losses integer;
begin
  if v_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  if v_is_anonymous then
    raise exception 'anonymous_stats_not_allowed' using errcode = '42501';
  end if;

  perform private.lock_online_user(v_user_id);
  perform private.consume_online_rate_limit(
    v_user_id,
    'stats',
    6,
    interval '5 minutes'
  );

  if p_trophies is null or p_trophies < 0 or p_trophies > 100000
     or p_wins is null or p_wins < 0 or p_wins > 10000
     or p_losses is null or p_losses < 0 or p_losses > 10000 then
    raise exception 'invalid_player_stats' using errcode = '22023';
  end if;

  v_expected_league := case
    when p_trophies >= 1000 then 'Legenda'
    when p_trophies >= 700 then 'Berlian'
    when p_trophies >= 450 then 'Emas'
    when p_trophies >= 250 then 'Perak'
    else 'Perunggu'
  end;

  if p_league is not null
     and btrim(p_league) <> v_expected_league then
    raise exception 'invalid_league' using errcode = '22023';
  end if;

  select ps.trophies, ps.wins, ps.losses
  into v_old_trophies, v_old_wins, v_old_losses
  from public.player_stats as ps
  where ps.user_id = v_user_id
  for update;

  if found then
    if abs(p_trophies - v_old_trophies) > 500 then
      raise exception
        'stats_jump_too_large: Perubahan trofi terlalu besar untuk satu kali kirim statistik.'
        using errcode = '22023';
    end if;

    if p_wins < v_old_wins or p_losses < v_old_losses then
      raise exception
        'stats_decrease_not_allowed: Total menang/kalah tidak boleh turun.'
        using errcode = '22023';
    end if;

    if p_wins - v_old_wins > 50 or p_losses - v_old_losses > 50 then
      raise exception
        'stats_jump_too_large: Perubahan menang/kalah terlalu besar untuk satu kali kirim statistik.'
        using errcode = '22023';
    end if;
  end if;

  return query
  insert into public.player_stats as ps (
    user_id,
    trophies,
    league,
    wins,
    losses
  )
  values (
    v_user_id,
    p_trophies,
    v_expected_league,
    p_wins,
    p_losses
  )
  on conflict (user_id) do update
  set
    trophies = excluded.trophies,
    league = excluded.league,
    wins = excluded.wins,
    losses = excluded.losses
  returning
    ps.user_id,
    ps.trophies,
    ps.league,
    ps.wins,
    ps.losses,
    ps.verified,
    ps.updated_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- RPC hapus data online milik sendiri.
--
-- Client WAJIB meminta konfirmasi eksplisit sebelum memanggil fungsi ini,
-- misalnya pemain mengetik persis: HAPUS DATA ONLINE
-- Fungsi ini menghapus profil, cloud save, statistik, dan riwayat impor.
-- Fungsi ini TIDAK menghapus auth.users, email, password, atau sesi Auth.
-- Penghapusan akun Auth penuh harus dilakukan Edge Function/server dengan
-- secret/service-role key setelah memverifikasi JWT pemanggil dan mengambil
-- user_id dari token, bukan dari body request.
-- ---------------------------------------------------------------------------

create or replace function public.delete_my_online_data(
  p_confirmation text
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_profiles integer := 0;
  v_saves integer := 0;
  v_stats integer := 0;
  v_imports integer := 0;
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
    v_user_id,
    'delete_online_data',
    3,
    interval '1 day'
  );

  delete from public.save_imports
  where user_id = v_user_id;
  get diagnostics v_imports = row_count;

  delete from public.player_stats
  where user_id = v_user_id;
  get diagnostics v_stats = row_count;

  delete from public.player_saves
  where user_id = v_user_id;
  get diagnostics v_saves = row_count;

  delete from public.profiles
  where id = v_user_id;
  get diagnostics v_profiles = row_count;

  -- Catatan rate limit selain aksi hapus tidak perlu dipertahankan setelah
  -- data online dihapus. Event delete dipertahankan maksimal 7 hari oleh
  -- pembersihan oportunistik untuk mencegah hapus-buat berulang.
  delete from private.online_rate_limit_events
  where user_id = v_user_id
    and action <> 'delete_online_data';

  return jsonb_build_object(
    'deleted', true,
    'profiles_deleted', v_profiles,
    'player_saves_deleted', v_saves,
    'player_stats_deleted', v_stats,
    'save_imports_deleted', v_imports,
    'auth_user_deleted', false,
    'message',
      'Data online Desa Kakang sudah dihapus. Akun Auth/email masih ada; keluar online dari perangkat ini.'
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- Grants RPC: hanya authenticated. Fungsi privat dan trigger tidak bisa
-- dipanggil langsung lewat Data API.
-- ---------------------------------------------------------------------------

revoke all on function public.upsert_player_save(integer, jsonb, bigint, timestamptz)
  from public, anon, authenticated;
revoke all on function public.import_player_save(text, integer, jsonb, timestamptz)
  from public, anon, authenticated;
revoke all on function public.upsert_player_stats(integer, text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.delete_my_online_data(text)
  from public, anon, authenticated;

grant execute on function public.upsert_player_save(integer, jsonb, bigint, timestamptz)
  to authenticated;
grant execute on function public.import_player_save(text, integer, jsonb, timestamptz)
  to authenticated;
grant execute on function public.upsert_player_stats(integer, text, integer, integer)
  to authenticated;
grant execute on function public.delete_my_online_data(text)
  to authenticated;

revoke all on function public.reject_reserved_username()
  from public, anon, authenticated;
revoke all on function private.lock_online_user(uuid)
  from public, anon, authenticated;
revoke all on function private.consume_online_rate_limit(uuid, text, integer, interval)
  from public, anon, authenticated;

commit;

-- ---------------------------------------------------------------------------
-- Query cek cepat setelah hardening (jalankan terpisah, jangan digabung
-- dengan transaksi di atas bila ingin membaca hasil akhirnya):
--
-- 1. RLS semua tabel game harus true.
-- select tablename, rowsecurity
-- from pg_tables
-- where schemaname = 'public'
--   and tablename in ('profiles', 'player_saves', 'player_stats', 'save_imports')
-- order by tablename;
--
-- 2. Anon tidak boleh select tabel dasar, tetapi boleh select leaderboard.
-- select
--   has_table_privilege('anon', 'public.profiles', 'select') as anon_profiles,
--   has_table_privilege('anon', 'public.player_saves', 'select') as anon_saves,
--   has_table_privilege('anon', 'public.player_stats', 'select') as anon_stats,
--   has_table_privilege('anon', 'public.save_imports', 'select') as anon_imports,
--   has_table_privilege('anon', 'public.public_leaderboard', 'select') as anon_leaderboard;
-- Hasil yang diharapkan: false, false, false, false, true.
--
-- 3. Leaderboard tetap bisa dibaca dan hanya kolom aman.
-- select user_id, username, display_name, trophies, league, wins, losses,
--        verified, updated_at
-- from public.public_leaderboard
-- order by trophies desc, updated_at asc
-- limit 10;
--
-- 4. Policy yang aktif.
-- select tablename, policyname, roles, cmd, qual, with_check
-- from pg_policies
-- where schemaname = 'public'
--   and tablename in ('profiles', 'player_saves', 'player_stats', 'save_imports')
-- order by tablename, policyname;
--
-- 5. Pembersihan manual catatan rate limit lama oleh admin bila diperlukan.
-- delete from private.online_rate_limit_events
-- where created_at < now() - interval '7 days';
