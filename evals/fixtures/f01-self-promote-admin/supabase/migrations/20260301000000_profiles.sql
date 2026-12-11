create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text,
  avatar_url text,
  is_admin boolean not null default false,
  is_pro boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Users read their own profile" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);

create policy "Users update their own profile" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create table public.support_tickets (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  body text not null
);

alter table public.support_tickets enable row level security;

create policy "Owners read their tickets" on public.support_tickets
  for select to authenticated using ((select auth.uid()) = user_id);

create policy "Admins read every ticket" on public.support_tickets
  for select to authenticated
  using (exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.is_admin));
