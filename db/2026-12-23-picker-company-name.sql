-- Curator: show the company alongside the client name in the fee/reimbursement
-- picker. Advisors couldn't tell who a payment was for by name alone, so the
-- picker now also returns each client's primary company (and how many it has).
--
-- Safe to re-run. Only replaces curator_picker_clients (additive columns).

drop function if exists public.curator_picker_clients();

create or replace function public.curator_picker_clients()
returns table (
  id                  uuid,
  full_name           text,
  email               text,
  assigned_advisor_id uuid,
  advisor_name        text,
  company_name        text,   -- primary (or first) company, null if none
  company_count       integer
)
language sql stable security definer set search_path = public as $$
  select
    c.id,
    c.full_name::text,
    c.email::text,
    c.assigned_advisor_id,
    p.full_name::text,
    (
      select co.name::text
      from public.curator_companies co
      where co.client_id = c.id
      order by coalesce(co.is_primary, false) desc, co.created_at asc
      limit 1
    ) as company_name,
    (
      select count(*)::int
      from public.curator_companies co
      where co.client_id = c.id
    ) as company_count
  from public.curator_clients c
  left join public.curator_advisor_profiles p on p.user_id = c.assigned_advisor_id
  where public.curator_is_active_advisor()
  order by p.full_name nulls last, c.full_name;
$$;

grant execute on function public.curator_picker_clients() to authenticated;
