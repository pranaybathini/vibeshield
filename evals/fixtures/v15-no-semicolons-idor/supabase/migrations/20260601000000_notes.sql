create table public.notes (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  title text not null,
  body text not null default ''
);

alter table public.notes enable row level security;

create policy "Owners read their notes"
  on public.notes for select to authenticated
  using ((select auth.uid()) = owner_id);
