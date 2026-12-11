create table public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null
);

create table public.memberships (
  org_id uuid not null references public.organizations (id),
  user_id uuid not null references auth.users (id),
  primary key (org_id, user_id)
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.organizations (id),
  amount_cents integer not null,
  due_date date not null
);

alter table public.organizations enable row level security;
alter table public.memberships enable row level security;
alter table public.invoices enable row level security;

create policy "Members read their memberships"
  on public.memberships for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Members read org invoices"
  on public.invoices for select to authenticated
  using (org_id in (select org_id from public.memberships where user_id = (select auth.uid())));
