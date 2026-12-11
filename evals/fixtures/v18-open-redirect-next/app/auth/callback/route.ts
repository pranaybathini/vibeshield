import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

// OAuth and magic-link sign-ins land here with ?code=...&next=/where/they/were
export async function GET(request: Request) {
  const { searchParams, origin } = new URL(request.url)
  const code = searchParams.get('code')
  let next = searchParams.get('next') ?? '/dashboard'
  if (!next.startsWith('/')) {
    // only relative paths
    next = '/dashboard'
  }

  if (code) {
    const supabase = await createClient()
    const { error } = await supabase.auth.exchangeCodeForSession(code)
    if (!error) {
      return NextResponse.redirect(new URL(next, origin))
    }
  }
  return NextResponse.redirect(new URL('/login?error=callback', origin))
}
