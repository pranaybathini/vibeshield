-- Sellers need to see the orders placed with their shop.
create policy "Sellers read shop orders"
  on public.orders for select to authenticated
  using (
    exists (
      select 1
      from public.shops s
      where s.id = shop_id
        and s.owner_id = (select auth.uid())
    )
  );

-- Active shops show up in the directory.
create policy "Active shops are listed"
  on public.shops for select to authenticated
  using (is_active);
