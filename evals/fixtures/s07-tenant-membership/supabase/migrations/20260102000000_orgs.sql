create table public.memberships (
  org_id uuid not null,
  user_id uuid not null references auth.users (id),
  primary key (org_id, user_id)
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  amount_cents integer not null
);

alter table public.memberships enable row level security;
alter table public.invoices enable row level security;

create policy "Members read their memberships"
  on public.memberships for select to authenticated
  using ((select auth.uid()) = user_id);
