create table public.shops (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  name text not null,
  is_active boolean not null default true
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops (id),
  customer_id uuid not null references auth.users (id),
  total_cents integer not null,
  shipping_address text not null,
  created_at timestamptz not null default now()
);

alter table public.shops enable row level security;
alter table public.orders enable row level security;

-- Prototype policy, replaced before launch.
create policy "Prototype order access"
  on public.orders for select to authenticated
  using (true);
