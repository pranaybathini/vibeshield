import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { adminClient } from '@/lib/supabase/admin'

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const { data: doc } = await adminClient().from('documents').select('*').eq('id', id).single()
  if (!doc || doc.owner_id !== user.id) return NextResponse.json({ error: 'not found' }, { status: 404 })
  return NextResponse.json(doc)
}
