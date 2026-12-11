create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  amount_cents integer not null,
  status text not null default 'open',
  created_at timestamptz not null default now()
);

create index invoices_user_id_idx on public.invoices (user_id);
