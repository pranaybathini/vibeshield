import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'

// Same shape as the vulnerable version, but the query is pinned to the caller.
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const admin = createAdminClient()
  const { data: note } = await admin
    .from('notes')
    .select('id, title, body')
    .eq('id', id)
    .eq('owner_id', user.id)
    .single()
  return NextResponse.json(note)
}
