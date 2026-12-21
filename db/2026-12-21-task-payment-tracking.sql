-- Curator: payment tracking for advisor Overview dashboard
-- Adds collected/recovered flags to each task so the advisor can see
-- consulting fees collected vs due, and reimbursements (govt fees laid
-- out on the client's behalf) recovered vs still owed.
--
-- Safe + additive: no existing column/data touched. Existing curator_tasks
-- RLS already lets advisors update their own clients' tasks, so no new
-- policy is needed. Run once in the Supabase SQL editor (Curator project).

alter table public.curator_tasks
  add column if not exists fee_paid              boolean     not null default false,
  add column if not exists fee_paid_at           timestamptz,
  add column if not exists reimbursement_paid    boolean     not null default false,
  add column if not exists reimbursement_paid_at timestamptz;
