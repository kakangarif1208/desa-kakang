-- Desa Kakang — Supabase MVP schema
-- Jalankan sekali di Supabase SQL Editor pada project baru "desa-kakang".
-- File ini dibuat idempotent sebisa mungkin agar aman dijalankan ulang
-- saat setup awal. File ini TIDAK berisi secret apa pun.
--
-- Prinsip keamanan:
-- 1. player_saves dan save_imports hanya bisa dibaca pemiliknya.
-- 2. Penulisan save/stats dilakukan lewat RPC yang memeriksa auth.uid().
-- 3. profiles/player_stats yang bisa dibaca publik hanya kolom aman.
-- 4. Guest anonymous tetap bisa cloud-save, tetapi tidak bisa menulis
--    statistik leaderboard sebelum upgrade ke akun permanen.

begin;

create extension if not exists pgcrypto;
create extension if not exists citext;

-- ---------------------------------------------------------------------------
-- Tabel inti
-- ---------------------------------------------------------------------------

create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username citext not null unique,
  display_name text,
  avatar_id text,
  frame_id text,
  hero_id text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint profiles_username_format check (
    char_length(username::text) between 3 and 20
    and username::text ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{1,18}[A-Za-z0-9]$'
  ),
  constraint profiles_display_name_length check (
    display_name is null or char_length(btrim(display_name)) between 1 and 40
  ),
  constraint profiles_avatar_id_length check (
    avatar_id is null or char_length(avatar_id) between 1 and 64
  ),
  constraint profiles_frame_id_length check (
    frame_id is null or char_length(frame_id) between 1 and 64
  ),
  constraint profiles_hero_id_length check (
    hero_id is null or char_length(hero_id) between 1 and 64
  )
);

create table if not exists public.player_saves (
  user_id uuid primary key references auth.users (id) on delete cascade,
  save_version integer not null default 1,
  save_data jsonb not null default '{}'::jsonb,
  revision bigint not null default 1,
  client_updated_at timestamptz,
  server_updated_at timestamptz not null default now(),

  constraint player_saves_save_version_positive check (save_version > 0),
  constraint player_saves_revision_positive check (revision > 0),
  constraint player_saves_save_data_object check (
    jsonb_typeof(save_data) = 'object'
  ),
  -- Batas awal 1 MB. Turunkan setelah ukuran save asli diukur.
  constraint player_saves_save_data_size check (
    octet_length(save_data::text) <= 1048576
  )
);

create table if not exists public.player_stats (
  user_id uuid primary key references auth.users (id) on delete cascade,
  trophies integer not null default 0,
  league text,
  wins integer not null default 0,
  losses integer not null default 0,
  verified boolean not null default false,
  updated_at timestamptz not null default now(),

  constraint player_stats_trophies_nonnegative check (trophies >= 0),
  constraint player_stats_wins_nonnegative check (wins >= 0),
  constraint player_stats_losses_nonnegative check (losses >= 0),
  constraint player_stats_league_length check (
    league is null or char_length(btrim(league)) between 1 and 40
  )
);

create table if not exists public.save_imports (
  user_id uuid not null references auth.users (id) on delete cascade,
  import_hash text not null,
  imported_at timestamptz not null default now(),

  primary key (user_id, import_hash),
  constraint save_imports_import_hash_format check (
    import_hash ~ '^[A-Fa-f0-9]{32,128}$'
  )
);

create index if not exists player_stats_trophies_idx
  on public.player_stats (trophies desc, updated_at asc);

create index if not exists save_imports_imported_at_idx
  on public.save_imports (imported_at desc);

comment on table public.profiles is
  'Profil publik pemain Desa Kakang. Jangan simpan email, PIN, atau password di tabel ini.';
comment on table public.player_saves is
  'Cloud save pribadi pemain. Hanya pemilik yang boleh membaca.';
comment on table public.player_stats is
  'Statistik leaderboard casual. verified hanya boleh diubah proses server tepercaya.';
comment on table public.save_imports is
  'Hash Save Code yang sudah diimpor, untuk mencegah impor dobel.';

-- ---------------------------------------------------------------------------
-- Trigger timestamp
-- ---------------------------------------------------------------------------

create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create or replace function public.set_player_saves_server_updated_at()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  new.server_updated_at = now();
  return new;
end;
$$;

drop trigger if exists profiles_set_updated_at on public.profiles;
create trigger profiles_set_updated_at
before update on public.profiles
for each row execute function public.set_updated_at();

drop trigger if exists player_stats_set_updated_at on public.player_stats;
create trigger player_stats_set_updated_at
before update on public.player_stats
for each row execute function public.set_updated_at();

drop trigger if exists player_saves_set_server_updated_at on public.player_saves;
create trigger player_saves_set_server_updated_at
before insert or update on public.player_saves
for each row execute function public.set_player_saves_server_updated_at();

-- ---------------------------------------------------------------------------
-- Row Level Security dan grants minimal
-- ---------------------------------------------------------------------------

alter table public.profiles enable row level security;
alter table public.player_saves enable row level security;
alter table public.player_stats enable row level security;
alter table public.save_imports enable row level security;

revoke all on table public.profiles from public, anon, authenticated;
revoke all on table public.player_saves from public, anon, authenticated;
revoke all on table public.player_stats from public, anon, authenticated;
revoke all on table public.save_imports from public, anon, authenticated;

-- Kolom profiles memang dirancang aman untuk publik: tidak ada email/PIN/save.
grant select on table public.profiles to anon, authenticated;
grant insert (id, username, display_name, avatar_id, frame_id, hero_id)
  on table public.profiles to authenticated;
grant update (username, display_name, avatar_id, frame_id, hero_id)
  on table public.profiles to authenticated;

-- Save hanya dibaca pemilik. Insert/update lewat RPC di bawah agar
-- revision check berjalan atomik dan kepemilikan tidak bisa dipalsukan.
grant select on table public.player_saves to authenticated;

-- Statistik leaderboard boleh dibaca publik. Tulis hanya lewat RPC,
-- sehingga client tidak bisa mengubah kolom verified secara langsung.
grant select on table public.player_stats to anon, authenticated;

-- Riwayat impor hanya bisa dibaca pemilik. Insert hanya lewat RPC
-- import_player_save agar pencatatan hash + penulisan save atomik dan
-- client tidak bisa memblokir hash tanpa benar-benar mengimpor save.
grant select on table public.save_imports to authenticated;

-- Policies: profiles
drop policy if exists profiles_select_public on public.profiles;
create policy profiles_select_public
on public.profiles
for select
to anon, authenticated
using (true);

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

-- Policies: player_saves (baca milik sendiri saja)
drop policy if exists player_saves_select_own on public.player_saves;
create policy player_saves_select_own
on public.player_saves
for select
to authenticated
using ((select auth.uid()) = user_id);

-- Policies: player_stats (baca publik, kolomnya aman)
drop policy if exists player_stats_select_public on public.player_stats;
create policy player_stats_select_public
on public.player_stats
for select
to anon, authenticated
using (true);

-- Policies: save_imports (milik sendiri saja)
drop policy if exists save_imports_select_own on public.save_imports;
create policy save_imports_select_own
on public.save_imports
for select
to authenticated
using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------------
-- Leaderboard publik
-- security_invoker=true berarti view menghormati RLS/grant pengguna yang
-- memanggilnya. Karena itu policy select publik pada profiles/player_stats
-- di atas memang disengaja, dan view ini hanya memilih kolom aman.
-- ---------------------------------------------------------------------------

create or replace view public.public_leaderboard
with (security_invoker = true)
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
  'Leaderboard publik Desa Kakang. Hanya kolom profil/statistik aman; tanpa email dan tanpa save_data.';

-- ---------------------------------------------------------------------------
-- RPC: upsert cloud save dengan revision check atomik
--
-- p_expected_revision:
--   null = timpa/buat tanpa cek revision (pakai hanya setelah user memilih
--          versi lokal saat konflik, atau untuk sinkronisasi pertama yang
--          sudah dikonfirmasi user)
--   0    = hanya berhasil bila save cloud belum ada
--   >0   = hanya berhasil bila revision cloud masih sama persis
--
-- Fungsi ini security definer karena client tidak diberi grant insert/update
-- langsung ke player_saves. Keamanannya bergantung pada pemeriksaan
-- auth.uid() di dalam fungsi; user_id tidak pernah diterima dari client.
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

  if p_save_version is null or p_save_version <= 0 then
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
-- RPC: impor Save Code secara atomik
-- Client menghitung SHA-256 hex dari Save Code asli, lalu mengirim hash-nya.
-- Jika hash yang sama sudah pernah diimpor user ini, fungsi mengembalikan
-- imported=false dan TIDAK menimpa save lagi.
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

  if p_import_hash is null
     or p_import_hash !~ '^[A-Fa-f0-9]{32,128}$' then
    raise exception 'invalid_import_hash' using errcode = '22023';
  end if;

  if p_save_version is null or p_save_version <= 0 then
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
-- RPC: upsert statistik leaderboard casual
--
-- Guest anonymous di Supabase memakai role authenticated, sama seperti user
-- permanen. Claim JWT is_anonymous dipakai di sini untuk mencegah guest
-- menulis statistik leaderboard. Guest tetap boleh membuat profile dan
-- cloud-save miliknya sendiri lewat policy/RPC save di atas.
--
-- Catatan anti-cheat: nilai dari client belum tepercaya. verified tidak
-- pernah diubah fungsi ini. Batas atas di bawah hanya sanity cap MVP.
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
begin
  if v_user_id is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  if v_is_anonymous then
    raise exception 'anonymous_stats_not_allowed' using errcode = '42501';
  end if;

  if p_trophies is null or p_trophies < 0 or p_trophies > 1000000
     or p_wins is null or p_wins < 0 or p_wins > 1000000
     or p_losses is null or p_losses < 0 or p_losses > 1000000 then
    raise exception 'invalid_player_stats' using errcode = '22023';
  end if;

  if p_league is not null
     and char_length(btrim(p_league)) not between 1 and 40 then
    raise exception 'invalid_league' using errcode = '22023';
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
    nullif(btrim(p_league), ''),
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

revoke all on function public.upsert_player_save(integer, jsonb, bigint, timestamptz)
  from public, anon, authenticated;
revoke all on function public.import_player_save(text, integer, jsonb, timestamptz)
  from public, anon, authenticated;
revoke all on function public.upsert_player_stats(integer, text, integer, integer)
  from public, anon, authenticated;

grant execute on function public.upsert_player_save(integer, jsonb, bigint, timestamptz)
  to authenticated;
grant execute on function public.import_player_save(text, integer, jsonb, timestamptz)
  to authenticated;
grant execute on function public.upsert_player_stats(integer, text, integer, integer)
  to authenticated;

-- Fungsi trigger tidak perlu bisa dipanggil langsung lewat API.
revoke all on function public.set_updated_at() from public, anon, authenticated;
revoke all on function public.set_player_saves_server_updated_at()
  from public, anon, authenticated;

commit;

-- Query cek cepat setelah menjalankan schema (opsional, jalankan terpisah):
-- select tablename, rowsecurity
-- from pg_tables
-- where schemaname = 'public'
--   and tablename in ('profiles', 'player_saves', 'player_stats', 'save_imports');
--
-- select * from public.public_leaderboard limit 10;
