-- ============================================================================
-- Curator — Advisor "Add client" (walk-in → lead)
-- ----------------------------------------------------------------------------
-- Lets any active advisor capture a walk-in client. It creates a LEAD in the
-- normal pipeline (onewindow_curator_leads), tagged to the advisor who added
-- it, so the super-admin can create the portal via the existing Convert step.
--
-- Safe to run more than once (idempotent). Run in the Curator Supabase SQL
-- editor (project rvxpbqlwgutfgffuycmu).
-- ============================================================================
begin;

-- 1. Attribution columns on the leads table -----------------------------------
alter table public.onewindow_curator_leads
  add column if not exists source             text,
  add column if not exists created_by_advisor uuid;

-- 2. Gate helper (created earlier in the firm-wide migration; re-create safely).
create or replace function public.curator_is_active_advisor()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.curator_advisor_profiles p
    where p.user_id = auth.uid() and coalesce(p.is_active, true)
  );
$$;

-- 3. Add a walk-in client as a lead ------------------------------------------
create or replace function public.curator_advisor_add_lead(
  _name           text,
  _email          text,
  _phone          text    default null,
  _business_type  text    default null,
  _stage          text    default null,
  _services       text[]  default null,
  _services_other text    default null,
  _message        text    default null
) returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  _id uuid;
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can add clients';
  end if;
  if _email is null or length(trim(_email)) = 0 then
    raise exception 'An email address is required so the portal invite can be sent later.';
  end if;

  insert into public.onewindow_curator_leads (
    name, email, phone, business_type, stage,
    services_requested, services_other, message,
    status, source, created_by_advisor
  ) values (
    nullif(trim(_name), ''),
    lower(trim(_email)),
    nullif(trim(_phone), ''),
    nullif(trim(_business_type), ''),
    nullif(_stage, ''),
    _services,
    nullif(trim(_services_other), ''),
    nullif(trim(_message), ''),
    'new',
    'walk_in',
    auth.uid()
  )
  returning id into _id;

  return _id;
end;
$$;

-- 4. Advisor's own walk-ins (so they can track portal status) ----------------
create or replace function public.curator_advisor_my_walkins()
returns table (
  id                     uuid,
  name                   text,
  email                  text,
  phone                  text,
  created_at             timestamptz,
  status                 text,
  converted_to_client_id uuid
)
language sql
security definer
set search_path = public
as $$
  select l.id, l.name::text, l.email::text, l.phone::text,
         l.created_at, l.status::text, l.converted_to_client_id
  from public.onewindow_curator_leads l
  where l.created_by_advisor = auth.uid()
    and public.curator_is_active_advisor()
  order by l.created_at desc
  limit 100;
$$;

-- 5. Grants -------------------------------------------------------------------
grant execute on function public.curator_is_active_advisor()                      to authenticated;
grant execute on function public.curator_advisor_add_lead(text,text,text,text,text,text[],text,text) to authenticated;
grant execute on function public.curator_advisor_my_walkins()                     to authenticated;

commit;
