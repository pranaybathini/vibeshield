insert into storage.buckets (id, name, public)
values ('invoices', 'invoices', false);

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', true);

create policy "Users read their own invoices"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'invoices'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Users upload their own invoices"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'invoices'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- Avatars are public images; anyone may view them.
create policy "Anyone can view avatars"
  on storage.objects for select
  using (bucket_id = 'avatars');

create policy "Users replace their own avatar"
  on storage.objects for update to authenticated
  using (bucket_id = 'avatars' and owner_id = (select auth.uid())::text);
