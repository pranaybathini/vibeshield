create table public.entries (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.entries enable row level security;

create policy "Owners manage entries" on public.entries
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
