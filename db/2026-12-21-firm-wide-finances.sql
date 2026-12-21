-- Curator: firm-wide advisor finances (Overview dashboard + quick-entry picker)
-- ---------------------------------------------------------------------------
-- Goal: every ACTIVE advisor can see, log and settle fees + reimbursements for
-- EVERY client in the practice — not only the clients the Super Admin assigned
-- to them. Clients themselves still see only their own data (unchanged).
--
-- RLS normally scopes curator_clients / curator_companies / curator_tasks to an
-- advisor's assigned clients. Rather than loosen those table policies (which
-- would also open the Clients and Deadlines tabs), we expose this cross-advisor
-- capability through a few SECURITY DEFINER functions, each gated so ONLY an
-- active advisor can call them. Run once in the Supabase SQL editor (Curator
-- project rvxpbqlwgutfgffuycmu).
--
-- Idempotent and additive. Safe to re-run.

begin;

-- 0) Make sure the payment-tracking columns exist (from the earlier migration).
alter table public.curator_tasks
  add column if not exists fee_paid              boolean     not null default false,
  add column if not exists fee_paid_at           timestamptz,
  add column if not exists reimbursement_paid    boolean     not null default false,
  add column if not exists reimbursement_paid_at timestamptz;

-- 1) Caller gate: is the current user an active advisor?
create or replace function public.curator_is_active_advisor()
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.curator_advisor_profiles p
    where p.user_id = auth.uid() and p.is_active
  );
$$;
grant execute on function public.curator_is_active_advisor() to authenticated;

-- 2) Firm-wide finances feed for the Overview dashboard (all tasks, all clients).
create or replace function public.curator_advisor_finances()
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
  company_retainer_accepted_at timestamptz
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
    co.name::text, co.annual_retainer::numeric, co.retainer_accepted_at
  from public.curator_tasks t
  left join public.curator_clients c          on c.id = t.client_id
  left join public.curator_advisor_profiles p on p.user_id = c.assigned_advisor_id
  left join public.curator_companies co       on co.id = t.company_id
  where public.curator_is_active_advisor()
  order by t.completed_at desc nulls last;
$$;
grant execute on function public.curator_advisor_finances() to authenticated;

-- 3) Every client in the practice, for the quick-entry picker.
create or replace function public.curator_picker_clients()
returns table (
  id                  uuid,
  full_name           text,
  email               text,
  assigned_advisor_id uuid,
  advisor_name        text
)
language sql stable security definer set search_path = public as $$
  select c.id, c.full_name::text, c.email::text, c.assigned_advisor_id, p.full_name::text
  from public.curator_clients c
  left join public.curator_advisor_profiles p on p.user_id = c.assigned_advisor_id
  where public.curator_is_active_advisor()
  order by p.full_name nulls last, c.full_name;
$$;
grant execute on function public.curator_picker_clients() to authenticated;

-- 4) Companies for a chosen client (any client).
create or replace function public.curator_picker_companies(_client_id uuid)
returns table (id uuid, name text, is_primary boolean)
language sql stable security definer set search_path = public as $$
  select co.id, co.name::text, coalesce(co.is_primary, false)
  from public.curator_companies co
  where co.client_id = _client_id
    and public.curator_is_active_advisor()
  order by coalesce(co.is_primary, false) desc, co.created_at asc;
$$;
grant execute on function public.curator_picker_companies(uuid) to authenticated;

-- 5) Log a fee / reimbursement entry (a completed task) against ANY client.
create or replace function public.curator_log_fee_entry(
  _client_id          uuid,
  _company_id         uuid,
  _title              text,
  _service_fee        numeric,
  _reimbursement      numeric,
  _fee_paid           boolean,
  _reimbursement_paid boolean,
  _completed_at       timestamptz
)
returns uuid
language plpgsql security definer set search_path = public as $$
declare
  _id  uuid;
  _now timestamptz := now();
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can log entries';
  end if;

  insert into public.curator_tasks (
    client_id, company_id, title, status, done_by, completed_at,
    service_fee, reimbursement,
    fee_paid, fee_paid_at, reimbursement_paid, reimbursement_paid_at,
    created_by
  ) values (
    _client_id, _company_id, _title, 'completed', 'curator', coalesce(_completed_at, _now),
    nullif(_service_fee, 0), nullif(_reimbursement, 0),
    coalesce(_fee_paid, false),           case when _fee_paid then _now end,
    coalesce(_reimbursement_paid, false), case when _reimbursement_paid then _now end,
    auth.uid()
  ) returning id into _id;

  return _id;
end;
$$;
grant execute on function public.curator_log_fee_entry(uuid, uuid, text, numeric, numeric, boolean, boolean, timestamptz) to authenticated;

-- 6) Mark a task's fee / reimbursement collected on ANY client.
create or replace function public.curator_set_task_paid(
  _task_id uuid,
  _kind    text,          -- 'fee' | 'reim'
  _paid    boolean
)
returns void
language plpgsql security definer set search_path = public as $$
declare _now timestamptz := now();
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can update payment status';
  end if;

  if _kind = 'fee' then
    update public.curator_tasks
      set fee_paid = _paid, fee_paid_at = case when _paid then _now end
    where id = _task_id;
  elsif _kind = 'reim' then
    update public.curator_tasks
      set reimbursement_paid = _paid, reimbursement_paid_at = case when _paid then _now end
    where id = _task_id;
  else
    raise exception 'Unknown kind: %', _kind;
  end if;
end;
$$;
grant execute on function public.curator_set_task_paid(uuid, text, boolean) to authenticated;

commit;
