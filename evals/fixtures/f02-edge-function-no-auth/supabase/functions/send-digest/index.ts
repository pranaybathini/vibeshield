// Meant to be called by a nightly cron job. Nothing checks that the caller is that job.
import { createClient } from 'npm:@supabase/supabase-js@2';

Deno.serve(async (_req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);

  const { data: users } = await supabase.from('notifications').select('user_id').eq('read', false);
  for (const row of users ?? []) {
    await supabase.from('notifications').insert({ user_id: row.user_id, title: 'You have unread notifications' });
  }
  return new Response('ok');
});
