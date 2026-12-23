-- ============================================================================
-- Curator — Walk-in acceptance + advisor assignment
-- ----------------------------------------------------------------------------
-- When an advisor adds a walk-in it becomes a PENDING lead. A super admin
-- reviews the queue, accepts it, and assigns it to an advisor (the same one
-- who added it, or a different one). After acceptance the admin converts it to
-- a portal via the existing Leads → Convert step.
--
-- Idempotent & re-runnable: every function is DROPped before (re)create, so it
-- works no matter which earlier version exists. Run in the Curator Supabase SQL
-- editor (rvxpbqlwgutfgffuycmu). Supersedes db/2026-12-21-advisor-add-client.sql.
--
-- NOTE: if you still see error 42P13, the editor is running OLD text — select
-- all (Cmd+A), delete, and paste THIS file fresh before Run.
-- ============================================================================
begin;

-- 1. Columns ------------------------------------------------------------------
alter table public.onewindow_curator_leads
  add column if not exists source              text,
  add column if not exists created_by_advisor  uuid,
  add column if not exists assigned_advisor_id uuid,
  add column if not exists accepted_at         timestamptz,
  add column if not exists accepted_by         uuid;

-- 2. Drop every function first (handles return-type / signature changes) ------
drop function if exists public.curator_advisor_add_lead(text,text,text,text,text,text[],text,text);
drop function if exists public.curator_advisor_add_lead(text,text,text,text,text[],text,text);
drop function if exists public.curator_advisor_my_walkins();
drop function if exists public.curator_pending_walkins();
drop function if exists public.curator_accept_walkin(uuid,uuid);

-- 3. Gate helpers (boolean return is stable → replace is fine) ----------------
create or replace function public.curator_is_active_advisor()
returns boolean language sql security definer set search_path = public as $$
  select exists (
    select 1 from public.curator_advisor_profiles p
    where p.user_id = auth.uid() and coalesce(p.is_active, true)
  );
$$;

create or replace function public.curator_is_super_admin()
returns boolean language sql security definer set search_path = public as $$
  select exists (
    select 1 from public.curator_advisor_profiles p
    where p.user_id = auth.uid() and p.role = 'super_admin' and coalesce(p.is_active, true)
  );
$$;

-- 4. Add a walk-in (no stage) -------------------------------------------------
create function public.curator_advisor_add_lead(
  _name           text,
  _email          text,
  _phone          text    default null,
  _business_type  text    default null,
  _services       text[]  default null,
  _services_other text    default null,
  _message        text    default null
) returns uuid
language plpgsql security definer set search_path = public as $$
declare _id uuid;
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can add clients';
  end if;
  if _email is null or length(trim(_email)) = 0 then
    raise exception 'An email address is required so the portal invite can be sent later.';
  end if;

  insert into public.onewindow_curator_leads (
    name, email, phone, business_type,
    services_requested, services_other, message,
    status, source, created_by_advisor
  ) values (
    nullif(trim(_name), ''),
    lower(trim(_email)),
    nullif(trim(_phone), ''),
    nullif(trim(_business_type), ''),
    _services,
    nullif(trim(_services_other), ''),
    nullif(trim(_message), ''),
    'new', 'walk_in', auth.uid()
  )
  returning id into _id;

  return _id;
end;
$$;

-- 5. Super admin: pending walk-in queue --------------------------------------
create function public.curator_pending_walkins()
returns table (
  id uuid, name text, email text, phone text, business_type text,
  message text, created_at timestamptz, created_by_advisor uuid, created_by_name text
)
language sql security definer set search_path = public as $$
  select l.id, l.name::text, l.email::text, l.phone::text, l.business_type::text,
         l.message::text, l.created_at, l.created_by_advisor, p.full_name::text
  from public.onewindow_curator_leads l
  left join public.curator_advisor_profiles p on p.user_id = l.created_by_advisor
  where l.source = 'walk_in'
    and l.accepted_at is null
    and l.converted_to_client_id is null
    and public.curator_is_super_admin()
  order by l.created_at asc;
$$;

-- 6. Super admin: accept + assign to an advisor ------------------------------
create function public.curator_accept_walkin(_lead_id uuid, _advisor_id uuid)
returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.curator_is_super_admin() then
    raise exception 'Only a super admin can accept walk-ins';
  end if;
  if not exists (
    select 1 from public.curator_advisor_profiles p
    where p.user_id = _advisor_id and coalesce(p.is_active, true)
  ) then
    raise exception 'Choose an active advisor to assign this to';
  end if;

  update public.onewindow_curator_leads
     set assigned_advisor_id = _advisor_id,
         accepted_at = now(),
         accepted_by = auth.uid()
   where id = _lead_id and source = 'walk_in';

  if not found then
    raise exception 'Walk-in not found';
  end if;
end;
$$;

-- 7. Advisor: my walk-ins (ones I added OR ones assigned to me) --------------
create function public.curator_advisor_my_walkins()
returns table (
  id uuid, name text, email text, phone text, created_at timestamptz,
  status text, converted_to_client_id uuid, accepted_at timestamptz,
  assigned_advisor_id uuid, assigned_advisor_name text,
  created_by_me boolean, assigned_to_me boolean
)
language sql security definer set search_path = public as $$
  select l.id, l.name::text, l.email::text, l.phone::text, l.created_at,
         l.status::text, l.converted_to_client_id, l.accepted_at,
         l.assigned_advisor_id, p.full_name::text,
         (l.created_by_advisor = auth.uid()) as created_by_me,
         (l.assigned_advisor_id = auth.uid()) as assigned_to_me
  from public.onewindow_curator_leads l
  left join public.curator_advisor_profiles p on p.user_id = l.assigned_advisor_id
  where (l.created_by_advisor = auth.uid() or l.assigned_advisor_id = auth.uid())
    and public.curator_is_active_advisor()
  order by l.created_at desc
  limit 100;
$$;

-- 8. Grants -------------------------------------------------------------------
grant execute on function public.curator_is_active_advisor()                       to authenticated;
grant execute on function public.curator_is_super_admin()                          to authenticated;
grant execute on function public.curator_advisor_add_lead(text,text,text,text,text[],text,text) to authenticated;
grant execute on function public.curator_pending_walkins()                         to authenticated;
grant execute on function public.curator_accept_walkin(uuid,uuid)                  to authenticated;
grant execute on function public.curator_advisor_my_walkins()                      to authenticated;

commit;
