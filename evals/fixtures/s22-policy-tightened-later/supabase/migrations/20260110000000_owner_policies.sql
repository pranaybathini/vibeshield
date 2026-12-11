drop policy "Prototype order access" on public.orders;

create policy "Owners manage their shop"
  on public.shops for all to authenticated
  using ((select auth.uid()) = owner_id)
  with check ((select auth.uid()) = owner_id);

create policy "Customers read their orders"
  on public.orders for select to authenticated
  using ((select auth.uid()) = customer_id);

create policy "Customers place orders"
  on public.orders for insert to authenticated
  with check ((select auth.uid()) = customer_id);
