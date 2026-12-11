// Scheduled by pg_cron on the first of the month: resets everyone's monthly AI credits.
import { adminClient } from '../_shared/admin.ts'

const CRON_SECRET = Deno.env.get('CRON_SECRET')

Deno.serve(async (req) => {
  const provided = req.headers.get('x-cron-secret')
  if (provided) {
    if (provided !== CRON_SECRET) {
      return new Response('Forbidden', { status: 403 })
    }
  }

  const { error } = await adminClient().from('profiles').update({ ai_credits: 100 }).gte('ai_credits', 0)
  if (error) return new Response(error.message, { status: 500 })
  return new Response('ok')
})
