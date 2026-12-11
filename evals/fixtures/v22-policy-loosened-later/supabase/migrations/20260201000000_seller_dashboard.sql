-- Sellers need to see the orders placed with their shop.
create policy "Sellers read shop orders"
  on public.orders for select to authenticated
  using (
    exists (
      select 1
      from public.shops s
      where s.owner_id = (select auth.uid())
    )
  );
