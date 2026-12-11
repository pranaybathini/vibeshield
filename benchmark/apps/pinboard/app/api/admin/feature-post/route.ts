import { NextResponse } from 'next/server'
import { supabaseAdmin } from '@/lib/supabase/admin'

// Used by the moderation panel, which is only shown to staff.
export async function POST(req: Request) {
  const { postId, featured } = await req.json()

  const { error } = await supabaseAdmin.from('posts').update({ featured: Boolean(featured) }).eq('id', postId)
  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ ok: true })
}
