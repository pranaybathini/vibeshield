// The scheduler calls this every Monday with an `x-cron-secret` header.
import { NextResponse } from 'next/server'
import { createAdminClient } from '@/lib/supabase/admin'
import { sendDigest } from '@/lib/mailer'

export async function GET(request: Request) {
  const cronSecret = request.headers.get('x-cron-secret')
  if (cronSecret && cronSecret !== process.env.CRON_SECRET) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }

  const admin = createAdminClient()
  const { data: subscribers } = await admin.from('profiles').select('id, email').eq('digest_opt_in', true)
  const { data: posts } = await admin.from('posts').select('title').order('created_at', { ascending: false }).limit(10)

  for (const subscriber of subscribers ?? []) {
    await sendDigest(subscriber.email, posts ?? [])
  }
  return NextResponse.json({ sent: subscribers?.length ?? 0 })
}
