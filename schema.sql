-- InSync: Supabase schema for a two-person, consent-controlled development MVP.
-- Run once in a NEW Supabase project's SQL Editor BEFORE signing up.
-- Never add health records or Supabase secret/service_role keys to a GitHub repository.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('tracker','partner')),
  display_name text not null default 'Member' check (char_length(display_name) between 1 and 60),
  created_at timestamptz not null default now()
);

create table if not exists public.tracker_settings (
  tracker_id uuid primary key references public.profiles(id) on delete cascade,
  period_start date,
  cycle_length integer not null default 28 check (cycle_length between 21 and 40),
  support_note text not null default '' check (char_length(support_note) <= 2000),
  share_phase boolean not null default false,
  share_next_period boolean not null default false,
  share_support boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.connections (
  id uuid primary key default gen_random_uuid(),
  tracker_id uuid not null unique references public.profiles(id) on delete cascade,
  partner_id uuid not null unique references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  constraint distinct_couple_members check (tracker_id <> partner_id)
);

create table if not exists public.invites (
  code text primary key,
  tracker_id uuid not null unique references public.profiles(id) on delete cascade,
  expires_at timestamptz not null default (now() + interval '48 hours')
);

-- Enable RLS on all tables, including ones only accessible by server functions.
alter table public.profiles enable row level security;
alter table public.tracker_settings enable row level security;
alter table public.connections enable row level security;
alter table public.invites enable row level security;

-- Profiles: users may only read their own profile, with no client role changes.
create policy "Read own profile" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);

-- Tracker data: only the owner can SELECT or UPDATE the underlying record.
-- The partner NEVER SELECTs this table directly, even if fields are shared.
create policy "Tracker reads own settings" on public.tracker_settings
  for select to authenticated using ((select auth.uid()) = tracker_id);
create policy "Tracker updates own settings" on public.tracker_settings
  for update to authenticated
  using ((select auth.uid()) = tracker_id)
  with check ((select auth.uid()) = tracker_id);

-- Couples may see their own connection metadata only.
create policy "Connected users view own connection" on public.connections
  for select to authenticated
  using ((select auth.uid()) = tracker_id or (select auth.uid()) = partner_id);
-- No direct client access or policies for invites.

revoke all on public.profiles, public.tracker_settings, public.connections, public.invites from anon;
revoke all on public.profiles, public.tracker_settings, public.connections, public.invites from authenticated;
grant select on public.profiles to authenticated;
grant select, update on public.tracker_settings to authenticated;
grant select on public.connections to authenticated;

-- Creates an immutable account role from vetted signup metadata.
create or replace function public.on_insync_signup()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare
  chosen_role text;
  chosen_name text;
begin
  chosen_role := new.raw_user_meta_data ->> 'role';
  if chosen_role not in ('tracker','partner') or chosen_role is null then
    raise exception 'Choose a valid InSync account type.';
  end if;
  chosen_name := left(coalesce(nullif(trim(new.raw_user_meta_data ->> 'display_name'),''),'Member'),60);
  insert into public.profiles(id,role,display_name)
    values (new.id,chosen_role,chosen_name);
  if chosen_role = 'tracker' then
    insert into public.tracker_settings(tracker_id) values (new.id);
  end if;
  return new;
end;
$$;

drop trigger if exists on_insync_auth_created on auth.users;
create trigger on_insync_auth_created
  after insert on auth.users
  for each row execute procedure public.on_insync_signup();

-- One-time invitation, generated only by the tracker. Default shares remain OFF.
create or replace function public.create_insync_invite()
returns text
language plpgsql security definer set search_path = ''
as $$
declare
  my_id uuid := auth.uid();
  invite_code text := replace(gen_random_uuid()::text,'-','');
begin
  if my_id is null or not exists (
    select 1 from public.profiles where id=my_id and role='tracker'
  ) then raise exception 'Only a signed-in cycle tracker can invite a partner.';
  end if;
  if exists(select 1 from public.connections where tracker_id=my_id) then
    raise exception 'Already connected. Disconnect before inviting again.';
  end if;
  delete from public.invites where tracker_id=my_id;
  insert into public.invites(code, tracker_id) values (invite_code, my_id);
  return invite_code;
end;
$$;

-- Partner redeems a random 122-bit invite. Lock prevents double redemption.
create or replace function public.redeem_insync_invite(p_code text)
returns void
language plpgsql security definer set search_path = ''
as $$
declare
  my_id uuid := auth.uid();
  found_tracker uuid;
begin
  if my_id is null or not exists (
    select 1 from public.profiles where id=my_id and role='partner'
  ) then raise exception 'Only a signed-in supporting partner can redeem an invite.';
  end if;
  if exists(select 1 from public.connections where partner_id=my_id) then
    raise exception 'This account is already connected.';
  end if;
  if p_code is null or p_code !~ '^[a-f0-9]{32}$' then
    raise exception 'Invalid invitation code.';
  end if;
  select i.tracker_id into found_tracker
    from public.invites i
   where i.code=p_code and i.expires_at>now()
   for update;
  if found_tracker is null then raise exception 'This invite has expired or was already used.'; end if;
  if exists(select 1 from public.connections where tracker_id=found_tracker) then
    raise exception 'That person is already connected.';
  end if;
  insert into public.connections(tracker_id,partner_id) values(found_tracker,my_id);
  delete from public.invites where tracker_id=found_tracker;
end;
$$;

-- Connection removal is available to either person and takes effect on future reads.
create or replace function public.disconnect_insync()
returns void
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null then raise exception 'Please sign in.'; end if;
  delete from public.connections
   where tracker_id=auth.uid() or partner_id=auth.uid();
  -- Existing invites are removed if the cycle tracker disconnects.
  delete from public.invites where tracker_id=auth.uid();
end;
$$;

-- A narrow server-only view. Explicitly returns ONLY fields currently shared.
-- The partner cannot query underlying cycle data via direct table access.
create or replace function public.get_insync_partner_snapshot()
returns jsonb
language plpgsql security definer set search_path = ''
as $$
declare
  snapshot record;
  day_index integer;
  estimated_phase text;
  estimated_start date;
begin
  if auth.uid() is null then raise exception 'Please sign in.'; end if;
  select p.display_name as tracker_name,
         s.period_start, s.cycle_length, s.support_note,
         s.share_phase, s.share_next_period, s.share_support
    into snapshot
    from public.connections c
    join public.profiles p on p.id=c.tracker_id
    join public.tracker_settings s on s.tracker_id=c.tracker_id
   where c.partner_id=auth.uid();

  if not found then return jsonb_build_object('connected',false); end if;

  if snapshot.period_start is not null then
    day_index := mod(mod((current_date - snapshot.period_start),snapshot.cycle_length)
                 + snapshot.cycle_length,snapshot.cycle_length);
    estimated_start := current_date + (snapshot.cycle_length - day_index);
    estimated_phase := case
      when day_index < 5 then 'Menstrual'
      when day_index < snapshot.cycle_length - 16 then 'Follicular'
      when day_index <= snapshot.cycle_length - 12 then 'Possible ovulatory window'
      else 'Luteal'
    end;
  end if;

  return jsonb_build_object(
    'connected',true,
    'tracker_name',snapshot.tracker_name,
    'phase',case when snapshot.share_phase then estimated_phase else null end,
    'next_period',case when snapshot.share_next_period then estimated_start else null end,
    'support_note',case when snapshot.share_support then snapshot.support_note else null end
  );
end;
$$;

-- Clear health-related data and sever the connection; login remains active.
create or replace function public.clear_my_insync_data()
returns void
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null or not exists(
    select 1 from public.profiles where id=auth.uid() and role='tracker'
  ) then raise exception 'Only the tracker can erase cycle data.'; end if;
  delete from public.connections where tracker_id=auth.uid();
  delete from public.invites where tracker_id=auth.uid();
  update public.tracker_settings set
    period_start=null,cycle_length=28,support_note='',
    share_phase=false,share_next_period=false,share_support=false,
    updated_at=now()
  where tracker_id=auth.uid();
end;
$$;

-- Function calls are available ONLY to signed-in users.
revoke all on function public.on_insync_signup() from public, anon, authenticated;
revoke all on function public.create_insync_invite() from public, anon;
revoke all on function public.redeem_insync_invite(text) from public, anon;
revoke all on function public.disconnect_insync() from public, anon;
revoke all on function public.get_insync_partner_snapshot() from public, anon;
revoke all on function public.clear_my_insync_data() from public, anon;
grant execute on function public.create_insync_invite() to authenticated;
grant execute on function public.redeem_insync_invite(text) to authenticated;
grant execute on function public.disconnect_insync() to authenticated;
grant execute on function public.get_insync_partner_snapshot() to authenticated;
grant execute on function public.clear_my_insync_data() to authenticated;
