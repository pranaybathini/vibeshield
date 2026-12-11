import { NextResponse } from 'next/server'
import { createAdminClient } from '@/lib/supabase/admin'

export async function POST(req: Request) {
  const event = await req.json()

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object
    const admin = createAdminClient()
    await admin
      .from('orgs')
      .update({ plan: 'pro', seats: 25 })
      .eq('id', session.metadata.org_id)
  }

  return NextResponse.json({ received: true })
}
