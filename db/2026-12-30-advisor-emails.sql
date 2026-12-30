-- Curator: let a super admin see each advisor's email when assigning a walk-in.
-- Two advisors shared the name "Tariq Hassan", so the name-only assign dropdown
-- let a walk-in be assigned to the wrong identity. This security-definer RPC
-- (super-admin only) returns advisor emails from auth.users so the dropdown can
-- show "Name — email". Safe to re-run.

create or replace function public.curator_advisor_emails()
returns table (user_id uuid, email text)
language sql stable security definer set search_path = public, auth as $$
  select p.user_id, u.email::text
  from public.curator_advisor_profiles p
  join auth.users u on u.id = p.user_id
  where public.curator_is_super_admin();
$$;

grant execute on function public.curator_advisor_emails() to authenticated;
