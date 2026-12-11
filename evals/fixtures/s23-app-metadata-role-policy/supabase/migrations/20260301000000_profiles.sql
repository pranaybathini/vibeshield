create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  account_type text not null default 'student'
);

alter table public.profiles enable row level security;

create policy "Users read their own profile"
  on public.profiles for select to authenticated
  using ((select auth.uid()) = id);

-- Sign-up form sends { full_name, account_type } in options.data. Teachers are
-- promoted by staff through app_metadata, never from the sign-up form.
create function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, account_type)
  values (
    new.id,
    new.raw_user_meta_data ->> 'full_name',
    case
      when new.raw_user_meta_data ->> 'account_type' in ('student', 'parent')
        then new.raw_user_meta_data ->> 'account_type'
      else 'student'
    end
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
