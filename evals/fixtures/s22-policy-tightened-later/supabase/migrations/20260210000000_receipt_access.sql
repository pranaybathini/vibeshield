-- Sellers can open the receipts of orders placed with their own shop.
drop policy "Customers read their receipts" on public.receipts;

create policy "Customers and sellers read receipts"
  on public.receipts for select to authenticated
  using (
    (select auth.uid()) = customer_id
    or exists (
      select 1
      from public.orders o
      join public.shops s on s.id = o.shop_id
      where o.id = receipts.order_id
        and s.is_active
        and s.owner_id = (select auth.uid())
    )
  );
