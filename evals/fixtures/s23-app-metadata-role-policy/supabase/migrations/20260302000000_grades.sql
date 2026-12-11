create table public.grades (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references auth.users (id),
  course text not null,
  score numeric(5, 2) not null,
  updated_at timestamptz not null default now()
);

alter table public.grades enable row level security;

-- app_metadata can only be changed with the service role.
create function public.is_teacher()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'teacher', false)
$$;

create policy "Students read their grades"
  on public.grades for select to authenticated
  using ((select auth.uid()) = student_id);

create policy "Teachers read all grades"
  on public.grades for select to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'teacher');

create policy "Teachers correct grades"
  on public.grades for update to authenticated
  using ((select public.is_teacher()))
  with check ((select public.is_teacher()));
