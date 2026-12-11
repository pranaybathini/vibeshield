create table public.wallets (
  user_id uuid primary key references auth.users (id),
  balance integer not null default 0
);

alter table public.wallets enable row level security;

create policy "Users read their own wallet"
  on public.wallets for select to authenticated
  using ((select auth.uid()) = user_id);

create or replace function public.transfer_credits(to_user uuid, amount integer)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if amount <= 0 then
    raise exception 'amount must be positive';
  end if;
  update public.wallets set balance = balance - amount where user_id = auth.uid();
  update public.wallets set balance = balance + amount where user_id = to_user;
end;
$$;

-- Creates a wallet for every new user. Runs as a trigger, not as an RPC.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.wallets (user_id) values (new.id);
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- Only the service role (nightly job) may call this.
create or replace function public.grant_monthly_bonus(target uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.wallets set balance = balance + 100 where user_id = target;
$$;

revoke execute on function public.grant_monthly_bonus(uuid) from public, anon, authenticated;
