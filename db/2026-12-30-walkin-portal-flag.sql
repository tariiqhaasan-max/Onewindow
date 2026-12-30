-- Curator: the "Your walk-ins" chip must distinguish a client you're WORKING
-- (no portal yet) from one whose portal/login has actually been created.
-- curator_advisor_my_walkins now also returns client_has_portal (true only when
-- the converted client has a login account, i.e. curator_clients.user_id set).
-- Return type changes → drop first. Idempotent.

drop function if exists public.curator_advisor_my_walkins();

create function public.curator_advisor_my_walkins()
returns table (
  id uuid, name text, email text, phone text, created_at timestamptz,
  status text, converted_to_client_id uuid, accepted_at timestamptz,
  assigned_advisor_id uuid, assigned_advisor_name text,
  created_by_me boolean, assigned_to_me boolean,
  client_has_portal boolean
)
language sql security definer set search_path = public as $$
  select l.id, l.name::text, l.email::text, l.phone::text, l.created_at,
         l.status::text, l.converted_to_client_id, l.accepted_at,
         l.assigned_advisor_id, p.full_name::text,
         (l.created_by_advisor = auth.uid())  as created_by_me,
         (l.assigned_advisor_id = auth.uid()) as assigned_to_me,
         (cc.user_id is not null)             as client_has_portal
  from public.onewindow_curator_leads l
  left join public.curator_advisor_profiles p on p.user_id = l.assigned_advisor_id
  left join public.curator_clients cc         on cc.id = l.converted_to_client_id
  where (l.created_by_advisor = auth.uid() or l.assigned_advisor_id = auth.uid())
    and public.curator_is_active_advisor()
  order by l.created_at desc
  limit 100;
$$;
grant execute on function public.curator_advisor_my_walkins() to authenticated;
