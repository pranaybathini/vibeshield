insert into storage.buckets (id, name, public)
values ('invoices', 'invoices', false);

create policy "Authenticated users can read invoices"
  on storage.objects for select to authenticated
  using (bucket_id = 'invoices');

create policy "Users upload into their own folder"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'invoices'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );
