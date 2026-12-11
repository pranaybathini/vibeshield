'use client';

import { createClient } from '@/lib/supabase/client';

export function SendCredits({ me, friend }: { me: string; friend: string }) {
  async function send() {
    const supabase = createClient();
    await supabase.rpc('transfer_credits', { from_user: me, to_user: friend, amount: 10 });
  }
  return <button onClick={send}>Send 10 credits</button>;
}
