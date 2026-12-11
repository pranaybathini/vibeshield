// Called by pg_cron with a shared secret; rejects every other caller.
import { adminClient } from '../_shared/admin.ts';

const CRON_SECRET = Deno.env.get('CRON_SECRET');

Deno.serve(async (req) => {
  if (!CRON_SECRET || req.headers.get('x-cron-secret') !== CRON_SECRET) {
    return new Response('Forbidden', { status: 403 });
  }
  const cutoff = new Date(Date.now() - 365 * 24 * 3600 * 1000).toISOString();
  await adminClient().from('entries').delete().lt('created_at', cutoff);
  return new Response('ok');
});
