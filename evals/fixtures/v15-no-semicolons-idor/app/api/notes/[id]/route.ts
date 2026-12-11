import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'

// Written without semicolons (Prettier "semi": false), the default in many
// Next.js starters. The admin client sits in a variable and the query chain
// continues on the following lines.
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
    .single()
  return NextResponse.json(note)
}
