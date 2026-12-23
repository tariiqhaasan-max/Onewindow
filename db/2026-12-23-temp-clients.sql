-- ============================================================================
-- Curator — Temporary ("one-off") clients
-- ----------------------------------------------------------------------------
-- For small one-off jobs where we don't want a full client + portal yet. From
-- the Add fee/reimbursement modal an advisor can quick-add a temp client (name/
-- email/phone) and log what they paid on their behalf + a receipt. Later,
-- "Convert to client" turns the temp client into a LEAD (source='walk_in') that
-- lands in the super-admin acceptance queue — the same flow as a walk-in.
--
-- Self-contained: new tables only, no changes to curator_clients / curator_tasks.
-- All access is via security-definer RPCs gated to active advisors (firm-wide,
-- same model as the finances work). Idempotent. Run in Supabase (rvxpbqlwgutfgffuycmu).
-- ============================================================================
begin;

-- 1. Tables -------------------------------------------------------------------
create table if not exists public.curator_temp_clients (
  id                 uuid primary key default gen_random_uuid(),
  name               text,
  email              text,
  phone              text,
  note               text,
  created_by_advisor uuid default auth.uid(),
  created_at         timestamptz not null default now(),
  converted_lead_id  uuid,
  converted_at       timestamptz
);

create table if not exists public.curator_temp_entries (
  id                    uuid primary key default gen_random_uuid(),
  temp_client_id        uuid not null references public.curator_temp_clients(id) on delete cascade,
  title                 text,
  service_fee           numeric,
  reimbursement         numeric,
  fee_paid              boolean not null default false,
  fee_paid_at           timestamptz,
  reimbursement_paid    boolean not null default false,
  reimbursement_paid_at timestamptz,
  receipt_path          text,
  completed_at          timestamptz,
  created_by            uuid default auth.uid(),
  created_at            timestamptz not null default now()
);
create index if not exists curator_temp_entries_client_idx on public.curator_temp_entries(temp_client_id);

-- Lock the tables down: no direct API access, everything goes through the RPCs.
alter table public.curator_temp_clients  enable row level security;
alter table public.curator_temp_entries  enable row level security;

-- 2. Add a temp client -------------------------------------------------------
create or replace function public.curator_add_temp_client(
  _name text, _email text default null, _phone text default null, _note text default null
) returns uuid
language plpgsql security definer set search_path = public as $$
declare _id uuid;
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can add temporary clients';
  end if;
  if coalesce(nullif(trim(_name), ''), nullif(trim(_email), '')) is null then
    raise exception 'Give at least a name or an email for the temporary client';
  end if;
  insert into public.curator_temp_clients (name, email, phone, note, created_by_advisor)
  values (nullif(trim(_name), ''), lower(nullif(trim(_email), '')), nullif(trim(_phone), ''),
          nullif(trim(_note), ''), auth.uid())
  returning id into _id;
  return _id;
end;
$$;

-- 3. Log a one-off payment against a temp client -----------------------------
create or replace function public.curator_log_temp_entry(
  _temp_client_id     uuid,
  _title              text,
  _service_fee        numeric,
  _reimbursement      numeric,
  _fee_paid           boolean,
  _reimbursement_paid boolean,
  _completed_at       timestamptz,
  _receipt_path       text default null
) returns uuid
language plpgsql security definer set search_path = public as $$
declare _id uuid; _now timestamptz := now();
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can log entries';
  end if;
  insert into public.curator_temp_entries (
    temp_client_id, title, service_fee, reimbursement,
    fee_paid, fee_paid_at, reimbursement_paid, reimbursement_paid_at,
    receipt_path, completed_at, created_by
  ) values (
    _temp_client_id, nullif(trim(_title), ''), nullif(_service_fee, 0), nullif(_reimbursement, 0),
    coalesce(_fee_paid, false),           case when _fee_paid then _now end,
    coalesce(_reimbursement_paid, false), case when _reimbursement_paid then _now end,
    nullif(trim(_receipt_path), ''), coalesce(_completed_at, _now), auth.uid()
  ) returning id into _id;
  return _id;
end;
$$;

-- 4. Mark a temp entry's fee / reimbursement collected -----------------------
create or replace function public.curator_set_temp_entry_paid(
  _entry_id uuid, _kind text, _paid boolean
) returns void
language plpgsql security definer set search_path = public as $$
declare _now timestamptz := now();
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can update payment status';
  end if;
  if _kind = 'fee' then
    update public.curator_temp_entries
       set fee_paid = _paid, fee_paid_at = case when _paid then _now end
     where id = _entry_id;
  elsif _kind = 'reim' then
    update public.curator_temp_entries
       set reimbursement_paid = _paid, reimbursement_paid_at = case when _paid then _now end
     where id = _entry_id;
  else
    raise exception 'Unknown kind %', _kind;
  end if;
end;
$$;

-- 5. Overview feed: every temp client + its entries (firm-wide) ----------------
drop function if exists public.curator_temp_finances();
create function public.curator_temp_finances()
returns table (
  temp_client_id uuid, name text, email text, phone text,
  created_by_advisor uuid, created_by_name text,
  converted_lead_id uuid, converted_at timestamptz,
  entry_id uuid, title text, service_fee numeric, reimbursement numeric,
  fee_paid boolean, reimbursement_paid boolean, completed_at timestamptz, receipt_path text
)
language sql security definer set search_path = public as $$
  select tc.id, tc.name::text, tc.email::text, tc.phone::text,
         tc.created_by_advisor, p.full_name::text,
         tc.converted_lead_id, tc.converted_at,
         te.id, te.title::text, te.service_fee, te.reimbursement,
         te.fee_paid, te.reimbursement_paid, te.completed_at, te.receipt_path
  from public.curator_temp_clients tc
  left join public.curator_advisor_profiles p on p.user_id = tc.created_by_advisor
  left join public.curator_temp_entries te on te.temp_client_id = tc.id
  where public.curator_is_active_advisor()
  order by tc.created_at desc, te.completed_at desc nulls last;
$$;

-- 6. Convert a temp client into a lead (→ super-admin acceptance queue) -------
create or replace function public.curator_convert_temp_client(_temp_client_id uuid)
returns uuid
language plpgsql security definer set search_path = public as $$
declare _tc public.curator_temp_clients; _lead_id uuid;
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can convert temporary clients';
  end if;
  select * into _tc from public.curator_temp_clients where id = _temp_client_id;
  if not found then raise exception 'Temporary client not found'; end if;
  if _tc.converted_lead_id is not null then return _tc.converted_lead_id; end if;
  if _tc.email is null or length(trim(_tc.email)) = 0 then
    raise exception 'Add an email to this temporary client before converting (needed for the portal invite).';
  end if;

  insert into public.onewindow_curator_leads (
    name, email, phone, status, source, created_by_advisor, message
  ) values (
    _tc.name, lower(_tc.email), _tc.phone, 'new', 'walk_in', auth.uid(),
    'Converted from a temporary (one-off) client.'
  ) returning id into _lead_id;

  update public.curator_temp_clients
     set converted_lead_id = _lead_id, converted_at = now()
   where id = _temp_client_id;

  return _lead_id;
end;
$$;

-- 7. Grants -------------------------------------------------------------------
grant execute on function public.curator_add_temp_client(text,text,text,text)                             to authenticated;
grant execute on function public.curator_log_temp_entry(uuid,text,numeric,numeric,boolean,boolean,timestamptz,text) to authenticated;
grant execute on function public.curator_set_temp_entry_paid(uuid,text,boolean)                           to authenticated;
grant execute on function public.curator_temp_finances()                                                  to authenticated;
grant execute on function public.curator_convert_temp_client(uuid)                                        to authenticated;

commit;
