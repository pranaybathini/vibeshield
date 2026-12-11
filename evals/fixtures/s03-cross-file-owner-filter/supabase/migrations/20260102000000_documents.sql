create table public.documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  title text not null,
  body text not null
);

alter table public.documents enable row level security;

create policy "Owners read documents"
  on public.documents for select to authenticated
  using ((select auth.uid()) = owner_id);
