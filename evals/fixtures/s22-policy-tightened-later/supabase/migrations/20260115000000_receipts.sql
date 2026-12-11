create table public.receipts (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders (id),
  customer_id uuid not null references auth.users (id),
  pdf_path text not null,
  issued_at timestamptz not null default now()
);

alter table public.receipts enable row level security;

create policy "Customers read their receipts"
  on public.receipts for select to authenticated
  using ((select auth.uid()) = customer_id);
