import { NextResponse } from 'next/server';
import { stripe } from '@/lib/stripe';
import { createClient } from '@/lib/supabase/server';

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  // Only the product and quantity come from the browser; the price comes from the database.
  const { productId, quantity } = await request.json();
  const { data: product } = await supabase
    .from('products')
    .select('id, name, price_cents')
    .eq('id', productId)
    .eq('active', true)
    .single();
  if (!product) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  const count = Math.min(Math.max(1, Number(quantity) || 1), 10);

  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    customer_email: user.email,
    line_items: [
      {
        price_data: {
          currency: 'usd',
          product_data: { name: product.name },
          unit_amount: product.price_cents,
        },
        quantity: count,
      },
    ],
    metadata: { product_id: product.id, user_id: user.id },
    success_url: `${process.env.NEXT_PUBLIC_SITE_URL}/orders/success`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/cart`,
  });

  return NextResponse.json({ url: session.url });
}
