'use client';

import { loadStripe } from '@stripe/stripe-js';

const stripePromise = loadStripe(process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!);

export function CheckoutButton({ plan }: { plan: string }) {
  async function onClick() {
    const res = await fetch('/api/checkout', { method: 'POST', body: JSON.stringify({ plan }) });
    const { sessionId } = await res.json();
    const stripe = await stripePromise;
    await stripe?.redirectToCheckout({ sessionId });
  }
  return <button onClick={onClick}>Upgrade</button>;
}
