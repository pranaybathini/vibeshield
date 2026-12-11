import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { stripe } from '@/lib/stripe'

export async function POST(req: Request) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const { orgId, seats, pricePerSeat } = await req.json()

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    customer_email: user.email,
    line_items: [
      {
        quantity: seats,
        price_data: {
          currency: 'usd',
          unit_amount: pricePerSeat,
          product_data: { name: 'Invoicely Pro seat' },
        },
      },
    ],
    metadata: { org_id: orgId },
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/billing?ok=1`,
    cancel_url: `${process.env.NEXT_PUBLIC_APP_URL}/billing`,
  })

  return NextResponse.json({ url: session.url })
}
