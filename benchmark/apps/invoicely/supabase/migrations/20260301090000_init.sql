-- Invoicely: organisations, members, customers and invoices.

create table public.orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  plan text not null default 'free',
  seats int not null default 3,
  created_at timestamptz not null default now()
);

create table public.org_members (
  org_id uuid not null references public.orgs (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null default 'member' check (role in ('owner', 'admin', 'member')),
  primary key (org_id, user_id)
);

create table public.customers (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  name text not null,
  email text not null,
  tax_id text
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  customer_id uuid references public.customers (id),
  number text not null,
  amount_cents bigint not null,
  status text not null default 'draft',
  created_at timestamptz not null default now()
);

-- Membership helper used by the policies below.
create or replace function public.is_member(target_org uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.org_members m
    where m.org_id = target_org and m.user_id = (select auth.uid())
  );
$$;

alter table public.orgs enable row level security;
alter table public.org_members enable row level security;
alter table public.invoices enable row level security;

create policy "members can read their org"
  on public.orgs for select to authenticated
  using (public.is_member(id));

create policy "members read their memberships"
  on public.org_members for select to authenticated
  using (user_id = (select auth.uid()));

create policy "signed-in users read invoices"
  on public.invoices for select to authenticated
  using (auth.uid() is not null);

create policy "members create invoices"
  on public.invoices for insert to authenticated
  with check (public.is_member(org_id));

-- Called from the dashboard's "Mark as paid" button.
create or replace function public.mark_invoice_paid(invoice uuid)
returns void
language plpgsql
security definer
as $$
begin
  update public.invoices set status = 'paid' where id = invoice;
end;
$$;
