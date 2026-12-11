create table public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  price_cents integer not null check (price_cents > 0),
  active boolean not null default true
);

alter table public.products enable row level security;

create policy "Active products are visible to everyone"
  on public.products for select to anon, authenticated
  using (active);
