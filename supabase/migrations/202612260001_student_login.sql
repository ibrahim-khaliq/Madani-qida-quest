-- Madani Qaida Quest: secure student login foundation
-- Run in Supabase SQL Editor only after reviewing the schema and backup.
-- Student PINs are stored as salted PBKDF2 hashes, never as plaintext.

create table if not exists public.student_credentials (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null unique references public.students(id) on delete cascade,
  username text not null unique,
  pin_salt text not null,
  pin_hash text not null,
  failed_attempts integer not null default 0 check (failed_attempts between 0 and 5),
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.student_sessions (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.students(id) on delete cascade,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

create index if not exists student_sessions_student_active_idx
  on public.student_sessions(student_id, expires_at)
  where revoked_at is null;

alter table public.student_credentials enable row level security;
alter table public.student_sessions enable row level security;

-- No browser/client role may read or write credentials or sessions.
revoke all on public.student_credentials from anon, authenticated;
revoke all on public.student_sessions from anon, authenticated;
grant all on public.student_credentials to service_role;
grant all on public.student_sessions to service_role;

create or replace function public.student_login_failure(p_credential_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.student_credentials
  set failed_attempts = least(failed_attempts + 1, 5),
      locked_until = case
        when failed_attempts + 1 >= 5 then now() + interval '15 minutes'
        else locked_until
      end,
      updated_at = now()
  where id = p_credential_id;
$$;

create or replace function public.student_login_success(p_credential_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.student_credentials
  set failed_attempts = 0, locked_until = null, updated_at = now()
  where id = p_credential_id;
$$;

revoke all on function public.student_login_failure(uuid) from public, anon, authenticated;
revoke all on function public.student_login_success(uuid) from public, anon, authenticated;
grant execute on function public.student_login_failure(uuid) to service_role;
grant execute on function public.student_login_success(uuid) to service_role;

-- Keep credentials username aligned with the teacher-managed student record.
create or replace function public.sync_student_credential_username()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.student_credentials
  set username = lower(trim(new.username)), updated_at = now()
  where student_id = new.id;
  return new;
end;
$$;

drop trigger if exists sync_student_credential_username_trigger on public.students;
create trigger sync_student_credential_username_trigger
after update of username on public.students
for each row execute function public.sync_student_credential_username();

revoke all on function public.sync_student_credential_username() from public, anon, authenticated;
