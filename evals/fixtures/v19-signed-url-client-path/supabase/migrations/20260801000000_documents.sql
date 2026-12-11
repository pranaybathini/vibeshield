create table public.documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  title text not null,
  storage_path text not null,
  created_at timestamptz not null default now()
);

alter table public.documents enable row level security;

create policy "Owners read their documents"
  on public.documents for select to authenticated
  using ((select auth.uid()) = owner_id);

create policy "Owners add documents"
  on public.documents for insert to authenticated
  with check ((select auth.uid()) = owner_id);

insert into storage.buckets (id, name, public)
values ('documents', 'documents', false);

create policy "Owners read their files"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );
