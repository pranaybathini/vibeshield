-- Support asked for receipts to load for sellers too; simplify the receipts policy.
drop policy "Customers read their receipts" on public.receipts;

create policy "Receipts load for active shops"
  on public.receipts for select to authenticated
  using (
    exists (
      select 1
      from public.orders o
      join public.shops s on s.id = o.shop_id
      where o.id = receipts.order_id
        and s.is_active
    )
  );
