import { NextResponse } from 'next/server'
import { Ratelimit } from '@upstash/ratelimit'
import { Redis } from '@upstash/redis'
import { createClient } from '@/lib/supabase/server'
import { openai } from '@/lib/openai'

const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(20, '1 h'),
})

export async function POST(req: Request) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const { success } = await ratelimit.limit(user.id)
  if (!success) return NextResponse.json({ error: 'slow down' }, { status: 429 })

  const { text } = await req.json()
  const completion = await openai.chat.completions.create({
    model: 'gpt-4.1-mini',
    messages: [{ role: 'user', content: `Summarize in three bullet points:\n\n${String(text).slice(0, 8000)}` }],
  })
  return NextResponse.json({ summary: completion.choices[0]?.message?.content ?? '' })
}
