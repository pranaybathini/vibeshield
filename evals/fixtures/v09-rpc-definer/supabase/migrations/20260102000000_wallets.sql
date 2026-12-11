create table public.wallets (
  user_id uuid primary key references auth.users (id),
  balance integer not null default 0
);

alter table public.wallets enable row level security;

create policy "Users read their own wallet"
  on public.wallets for select to authenticated
  using ((select auth.uid()) = user_id);

create or replace function public.transfer_credits(from_user uuid, to_user uuid, amount integer)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.wallets set balance = balance - amount where user_id = from_user;
  update public.wallets set balance = balance + amount where user_id = to_user;
end;
$$;
