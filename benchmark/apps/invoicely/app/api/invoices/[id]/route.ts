import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'

// Invoice detail for the PDF preview. Uses the admin client so the PDF
// renderer can also read the customer's billing details.
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const admin = createAdminClient()
  const { data: invoice, error } = await admin
    .from('invoices')
    .select('*, customers(name, email, tax_id)')
    .eq('id', id)
    .single()
  if (error) return NextResponse.json({ error: 'not found' }, { status: 404 })
  return NextResponse.json(invoice)
}
