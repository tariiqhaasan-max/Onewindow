-- Curator: update an existing task's fee/reimbursement from the quick-entry modal.
-- ---------------------------------------------------------------------------
-- Problem: logging a consulting fee and a reimbursement for the SAME job via
-- "Add fee / reimbursement" created TWO completed tasks → two lines in Client
-- balances. The modal now lets you LINK the entry to an existing task; saving
-- then UPDATES that task (one line) instead of inserting a new one.
--
-- Mirrors curator_log_fee_entry (security definer, gated to active advisors)
-- so it works firm-wide, not only for the advisor's own clients. Does NOT
-- change the task's status (an open task stays open; a completed one stays
-- completed) — it only (re)sets the amounts, paid flags, date, company, title.
--
-- Idempotent. Run in Supabase SQL editor (Curator project rvxpbqlwgutfgffuycmu).

begin;

create or replace function public.curator_update_fee_entry(
  _task_id             uuid,
  _company_id          uuid,
  _title               text,
  _service_fee         numeric,
  _reimbursement       numeric,
  _fee_paid            boolean,
  _reimbursement_paid  boolean,
  _completed_at        timestamptz
)
returns uuid
language plpgsql security definer set search_path = public as $$
declare
  _now timestamptz := now();
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can edit entries';
  end if;

  update public.curator_tasks t set
    company_id            = coalesce(_company_id, t.company_id),
    title                 = coalesce(nullif(_title, ''), t.title),
    service_fee           = nullif(_service_fee, 0),
    reimbursement         = nullif(_reimbursement, 0),
    fee_paid              = coalesce(_fee_paid, false),
    fee_paid_at           = case when _fee_paid then coalesce(t.fee_paid_at, _now) end,
    reimbursement_paid    = coalesce(_reimbursement_paid, false),
    reimbursement_paid_at = case when _reimbursement_paid then coalesce(t.reimbursement_paid_at, _now) end,
    completed_at          = coalesce(_completed_at, t.completed_at)
  where t.id = _task_id;

  if not found then
    raise exception 'Task not found';
  end if;

  return _task_id;
end;
$$;

grant execute on function public.curator_update_fee_entry(uuid, uuid, text, numeric, numeric, boolean, boolean, timestamptz) to authenticated;

commit;
