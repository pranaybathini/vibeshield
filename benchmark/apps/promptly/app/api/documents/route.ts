import { NextRequest, NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { adminClient } from '@/lib/supabase/admin'

// Lists documents for the sidebar. The client passes its own user id.
export async function GET(req: NextRequest) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })

  const userId = req.nextUrl.searchParams.get('userId')
  const { data } = await adminClient()
    .from('documents')
    .select('id, title, updated_at')
    .eq('owner_id', userId)
    .order('updated_at', { ascending: false })
  return NextResponse.json(data ?? [])
}
