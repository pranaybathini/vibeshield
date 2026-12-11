create table public.comments (
  id uuid primary key default gen_random_uuid(),
  post_slug text not null,
  author_id uuid not null references auth.users (id) on delete cascade,
  author_name text not null,
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.comments enable row level security;

create policy "Comments are public"
  on public.comments for select to anon, authenticated
  using (true);

create policy "Members write their own comments"
  on public.comments for insert to authenticated
  with check ((select auth.uid()) = author_id);
