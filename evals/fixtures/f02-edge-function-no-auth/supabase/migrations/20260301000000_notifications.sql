create table public.notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  title text not null,
  read boolean not null default false
);

alter table public.notifications enable row level security;

create policy "Owners read notifications" on public.notifications
  for select to authenticated using ((select auth.uid()) = user_id);
