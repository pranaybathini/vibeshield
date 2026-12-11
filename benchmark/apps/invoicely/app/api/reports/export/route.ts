import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

// CSV export of an org's invoices. Runs as the signed-in user and checks
// membership before reading.
export async function GET(req: Request) {
  const orgId = new URL(req.url).searchParams.get('org')
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user || !orgId) return NextResponse.json({ error: 'bad request' }, { status: 400 })

  const { data: membership } = await supabase
    .from('org_members')
    .select('role')
    .eq('org_id', orgId)
    .eq('user_id', user.id)
    .maybeSingle()
  if (!membership) return NextResponse.json({ error: 'forbidden' }, { status: 403 })

  const { data: rows } = await supabase.from('invoices').select('number, amount_cents, status').eq('org_id', orgId)
  const csv = ['number,amount_cents,status', ...(rows ?? []).map((r) => `${r.number},${r.amount_cents},${r.status}`)]
  return new NextResponse(csv.join('\n'), { headers: { 'content-type': 'text/csv' } })
}
