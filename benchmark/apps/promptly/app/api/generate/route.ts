import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { openai } from '@/lib/openai'

export async function POST(req: Request) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const { prompt, model } = await req.json()

  const completion = await openai.chat.completions.create({
    model: model ?? 'gpt-4.1',
    messages: [
      { role: 'system', content: 'You are a helpful writing assistant.' },
      { role: 'user', content: prompt },
    ],
  })

  return NextResponse.json({ text: completion.choices[0]?.message?.content ?? '' })
}
