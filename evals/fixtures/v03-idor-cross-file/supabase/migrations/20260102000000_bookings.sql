create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  hotel_name text not null,
  check_in date not null,
  guest_passport_number text
);

alter table public.bookings enable row level security;

create policy "Guests read their own bookings"
  on public.bookings for select to authenticated
  using ((select auth.uid()) = user_id);
