create table public.statements (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  period text not null,
  total_cents integer not null
);

alter table public.statements enable row level security;

create policy "Users read their own statements"
  on public.statements for select to authenticated
  using ((select auth.uid()) = user_id);
