'use server';

import { redirect } from 'next/navigation';
import { stripe } from '@/lib/stripe';
import { createClient } from '@/lib/supabase/server';

// Stripe Price IDs live on the server; the client only names a plan.
const PLAN_PRICES: Record<string, string> = {
  starter: process.env.STRIPE_PRICE_STARTER!,
  pro: process.env.STRIPE_PRICE_PRO!,
};

export async function startSubscription(plan: string) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error('Unauthorized');

  const priceId = PLAN_PRICES[plan];
  if (!priceId) throw new Error('Unknown plan');

  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    customer_email: user.email,
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: `${process.env.NEXT_PUBLIC_SITE_URL}/billing?status=success`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/billing`,
  });
  redirect(session.url!);
}
