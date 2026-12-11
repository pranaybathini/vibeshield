-- Promptly: accounts with credits, saved documents and usage events.

create table public.accounts (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  credits integer not null default 20,
  plan text not null default 'free',
  created_at timestamptz not null default now()
);

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  title text not null default 'Untitled',
  content text not null default '',
  shared_with text[] not null default '{}',
  updated_at timestamptz not null default now()
);

create table public.usage_events (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  tokens integer not null,
  created_at timestamptz not null default now()
);

alter table public.accounts enable row level security;
alter table public.documents enable row level security;
alter table public.usage_events enable row level security;

create policy "read own account"
  on public.accounts for select to authenticated
  using ((select auth.uid()) = id);

create policy "update own account"
  on public.accounts for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create policy "owners manage documents"
  on public.documents for all to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

-- usage_events is written by the server only: RLS on, no policies.

create or replace function public.consume_credits(p_user uuid, amount integer)
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  remaining integer;
begin
  update public.accounts set credits = credits - amount where id = p_user returning credits into remaining;
  return remaining;
end;
$$;

create or replace function public.my_credits()
returns integer
language sql
stable
security definer
set search_path = ''
as $$
  select credits from public.accounts where id = (select auth.uid());
$$;
