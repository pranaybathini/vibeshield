create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  credits integer not null default 10,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Profiles are readable by their owner"
  on public.profiles for select to authenticated
  using ((select auth.uid()) = id);
