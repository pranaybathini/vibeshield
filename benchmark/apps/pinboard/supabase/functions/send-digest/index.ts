import { createClient } from 'jsr:@supabase/supabase-js@2'

// Weekly digest. Scheduled with pg_cron.
Deno.serve(async (req) => {
  const { since } = await req.json()
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)

  const { data: posts } = await admin.from('posts').select('id, body, author_id').gte('created_at', since).limit(50)
  const { data: users } = await admin.from('profiles').select('id, username')

  await admin.from('posts').update({ featured: false }).lt('created_at', since)

  return new Response(JSON.stringify({ posts: posts?.length ?? 0, users: users?.length ?? 0 }), {
    headers: { 'content-type': 'application/json' },
  })
})
