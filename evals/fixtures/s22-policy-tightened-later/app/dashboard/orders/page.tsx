import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'

export default async function SellerOrdersPage() {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  // RLS decides which orders come back.
  const { data: orders } = await supabase
    .from('orders')
    .select('id, total_cents, created_at')
    .order('created_at', { ascending: false })

  return (
    <main>
      <h1>Orders</h1>
      <ul>
        {(orders ?? []).map((order) => (
          <li key={order.id}>
            {new Date(order.created_at).toLocaleDateString()}: {(order.total_cents / 100).toFixed(2)}
          </li>
        ))}
      </ul>
    </main>
  )
}
