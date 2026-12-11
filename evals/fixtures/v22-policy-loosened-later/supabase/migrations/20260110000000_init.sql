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

create policy "Owners manage their shop"
  on public.shops for all to authenticated
  using ((select auth.uid()) = owner_id)
  with check ((select auth.uid()) = owner_id);

create policy "Customers read their orders"
  on public.orders for select to authenticated
  using ((select auth.uid()) = customer_id);

create policy "Customers place orders"
  on public.orders for insert to authenticated
  with check ((select auth.uid()) = customer_id);
