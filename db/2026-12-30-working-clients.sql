-- Curator: let an advisor WORK a client before issuing a portal login.
-- ---------------------------------------------------------------------------
-- A portal-less client is a curator_clients row with user_id = NULL (no auth
-- account yet). The advisor can log fees, tasks and docs against it; the login
-- is attached later via the "Create portal" step (curator-admin worker).
--
-- Clients see only rows where user_id = auth.uid(), so a NULL-user_id row is
-- invisible to every client and visible to the advisor via assignment — no RLS
-- change needed. Idempotent. Run in Supabase (Curator rvxpbqlwgutfgffuycmu).

begin;

-- 1) Allow portal-less clients.
alter table public.curator_clients alter column user_id drop not null;

-- 2) Convert an accepted + assigned walk-in into a portal-less WORKING client.
--    No auth account is created here. Gated to the assigned advisor / super admin.
create or replace function public.curator_start_working_client(_lead_id uuid)
returns uuid
language plpgsql security definer set search_path = public as $$
declare
  _lead public.onewindow_curator_leads%rowtype;
  _cid  uuid;
begin
  if not public.curator_is_active_advisor() then
    raise exception 'Only an active advisor can start a client';
  end if;

  select * into _lead from public.onewindow_curator_leads where id = _lead_id;
  if not found then raise exception 'Walk-in not found'; end if;

  if not (public.curator_is_super_admin() or _lead.assigned_advisor_id = auth.uid()) then
    raise exception 'This walk-in is not assigned to you';
  end if;

  -- Already converted → return the existing client (idempotent).
  if _lead.converted_to_client_id is not null then
    return _lead.converted_to_client_id;
  end if;

  insert into public.curator_clients
    (user_id, email, full_name, phone, business_type, status, assigned_advisor_id)
  values
    (null, _lead.email, _lead.name, _lead.phone, _lead.business_type, 'prospect',
     coalesce(_lead.assigned_advisor_id, auth.uid()))
  returning id into _cid;

  update public.onewindow_curator_leads
     set converted_to_client_id = _cid, converted_at = now()
   where id = _lead_id;

  return _cid;
end;
$$;
grant execute on function public.curator_start_working_client(uuid) to authenticated;

commit;
