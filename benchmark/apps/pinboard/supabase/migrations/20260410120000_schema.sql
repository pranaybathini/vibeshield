-- Pinboard: public profiles, posts, direct messages and avatars.

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text unique not null,
  display_name text,
  avatar_url text,
  is_verified boolean not null default false,
  updated_at timestamptz not null default now()
);

create table public.posts (
  id bigint generated always as identity primary key,
  author_id uuid not null references auth.users (id) on delete cascade,
  body text not null,
  visibility text not null default 'public' check (visibility in ('public', 'followers', 'private')),
  featured boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.messages (
  id bigint generated always as identity primary key,
  sender_id uuid not null references auth.users (id),
  recipient_id uuid not null references auth.users (id),
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.posts enable row level security;
alter table public.messages enable row level security;

create policy "Public profiles are viewable by everyone"
  on public.profiles for select
  using (true);

create policy "Users can update their own profile"
  on public.profiles for update to authenticated
  using ((select auth.uid()) = id);

create policy "Read public posts and your own"
  on public.posts for select
  using (visibility = 'public' or author_id = (select auth.uid()));

create policy "Authors create posts"
  on public.posts for insert to authenticated
  with check (author_id = (select auth.uid()));

create policy "Participants read messages"
  on public.messages for select to authenticated
  using ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id);

create policy "Signed-in users send messages"
  on public.messages for insert to authenticated
  with check (true);

-- Avatars
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);

create policy "Avatar images are publicly accessible"
  on storage.objects for select
  using (bucket_id = 'avatars');

create policy "Signed-in users manage avatars"
  on storage.objects for all to authenticated
  using (bucket_id = 'avatars')
  with check (bucket_id = 'avatars');
