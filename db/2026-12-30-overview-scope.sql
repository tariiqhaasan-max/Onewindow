-- Curator: scope the advisor Overview per advisor.
-- ---------------------------------------------------------------------------
-- New rule (replaces the fully firm-wide feed): an advisor's Overview shows
--   • their OWN clients (assigned to them), plus
--   • any OTHER advisor's client they personally logged a fee/reimbursement for
--     (curator_tasks.created_by = them, stamped by curator_log_fee_entry).
-- Super admins still receive the whole practice (so they can expand to "All
-- advisors" in the UI), but the UI defaults everyone to their own scope.
--
-- The quick-entry picker (curator_picker_clients) stays firm-wide so you can
-- still pick anyone's client to pay on their behalf.
--
-- Idempotent. Run in Supabase SQL editor (Curator project rvxpbqlwgutfgffuycmu).

begin;

-- Gate helpers (safe re-create).
create or replace function public.curator_is_active_advisor()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.curator_advisor_profiles p
                 where p.user_id = auth.uid() and coalesce(p.is_active, true));
$$;
grant execute on function public.curator_is_active_advisor() to authenticated;

create or replace function public.curator_is_super_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.curator_advisor_profiles p
                 where p.user_id = auth.uid() and p.role = 'super_admin'
                   and coalesce(p.is_active, true));
$$;
grant execute on function public.curator_is_super_admin() to authenticated;

-- Return type changes (adds logged_by_advisor) → must drop first.
drop function if exists public.curator_advisor_finances();

create function public.curator_advisor_finances()
returns table (
  id                          uuid,
  client_id                   uuid,
  company_id                  uuid,
  title                       text,
  status                      text,
  service_fee                 numeric,
  reimbursement               numeric,
  fee_paid                    boolean,
  reimbursement_paid          boolean,
  completed_at                timestamptz,
  client_name                 text,
  client_email                text,
  assigned_advisor_id         uuid,
  advisor_name                text,
  company_name                text,
  company_annual_retainer     numeric,
  company_retainer_accepted_at timestamptz,
  logged_by_advisor           uuid
)
language sql stable security definer set search_path = public as $$
  select
    t.id, t.client_id, t.company_id,
    t.title::text, t.status::text,
    t.service_fee::numeric, t.reimbursement::numeric,
    coalesce(t.fee_paid, false), coalesce(t.reimbursement_paid, false),
    t.completed_at,
    c.full_name::text, c.email::text,
    c.assigned_advisor_id, p.full_name::text,
    co.name::text, co.annual_retainer::numeric, co.retainer_accepted_at,
    t.created_by
  from public.curator_tasks t
  left join public.curator_clients c          on c.id = t.client_id
  left join public.curator_advisor_profiles p on p.user_id = c.assigned_advisor_id
  left join public.curator_companies co       on co.id = t.company_id
  where public.curator_is_active_advisor()
    and (
      public.curator_is_super_admin()          -- oversight: whole practice
      or c.assigned_advisor_id = auth.uid()     -- my own clients
      or t.created_by = auth.uid()              -- clients I paid for
    )
  order by t.completed_at desc nulls last;
$$;
grant execute on function public.curator_advisor_finances() to authenticated;

commit;
