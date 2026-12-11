create table public.memberships (
  org_id uuid not null,
  user_id uuid not null references auth.users (id),
  primary key (org_id, user_id)
);

create table public.projects (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  name text not null
);

alter table public.memberships enable row level security;
alter table public.projects enable row level security;

create or replace function public.is_org_member(target_org uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.memberships
    where org_id = target_org and user_id = (select auth.uid())
  );
$$;

create policy "Members read memberships"
  on public.memberships for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Members read org projects"
  on public.projects for select to authenticated
  using (public.is_org_member(org_id));
