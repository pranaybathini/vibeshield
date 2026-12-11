create table public.members (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  role text not null default 'member' check (role in ('member', 'admin')),
  plan text not null default 'free'
);

alter table public.members enable row level security;

create policy "Members read their own row" on public.members
  for select to authenticated using ((select auth.uid()) = id);

create policy "Members update their own row" on public.members
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

-- RLS cannot restrict columns, so privileged columns are frozen for client roles here.
create function public.members_protect_privileged_columns() returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if auth.role() <> 'service_role'
     and (new.role is distinct from old.role or new.plan is distinct from old.plan) then
    raise exception 'role and plan can only be changed by the server' using errcode = '42501';
  end if;
  return new;
end;
$$;

create trigger members_protect_privileged_columns
  before update on public.members
  for each row execute function public.members_protect_privileged_columns();
