import { NextResponse } from 'next/server';
import type Stripe from 'stripe';
import { createAdminClient } from '@/lib/supabase/admin';

// Stripe posts JSON events here after checkout and on subscription changes.
export async function POST(request: Request) {
  const event = (await request.json()) as Stripe.Event;
  const admin = createAdminClient();

  switch (event.type) {
    case 'checkout.session.completed': {
      const session = event.data.object as Stripe.Checkout.Session;
      await admin
        .from('profiles')
        .update({ plan: 'pro', stripe_customer_id: session.customer as string })
        .eq('id', session.client_reference_id!);
      break;
    }
    case 'customer.subscription.deleted': {
      const subscription = event.data.object as Stripe.Subscription;
      await admin
        .from('profiles')
        .update({ plan: 'free' })
        .eq('stripe_customer_id', subscription.customer as string);
      break;
    }
  }

  return NextResponse.json({ received: true });
}
