create table public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  price_cents integer not null
);

create table public.carts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  product_id uuid not null references public.products (id),
  quantity integer not null default 1
);

alter table public.products enable row level security;
alter table public.carts enable row level security;

-- The catalogue is public on purpose.
create policy "Anyone can browse products"
  on public.products for select to anon, authenticated
  using (true);

create policy "Shoppers manage their own cart"
  on public.carts for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create table public.payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users (id),
  stripe_session_id text not null,
  status text not null
);

alter table public.payments enable row level security;
