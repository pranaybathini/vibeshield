// Verifies the caller's JWT, then reads only the caller's rows with the service role.
import { adminClient } from '../_shared/admin.ts';

Deno.serve(async (req) => {
  const token = req.headers.get('Authorization')?.replace('Bearer ', '');
  if (!token) return new Response('Unauthorized', { status: 401 });

  const supabase = adminClient();
  const {
    data: { user },
  } = await supabase.auth.getUser(token);
  if (!user) return new Response('Unauthorized', { status: 401 });

  const { data } = await supabase.from('entries').select('*').eq('user_id', user.id);
  return Response.json(data);
});
