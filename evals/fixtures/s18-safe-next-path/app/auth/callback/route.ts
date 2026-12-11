import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

// OAuth and magic-link sign-ins land here with ?code=...&next=/where/they/were
export async function GET(request: Request) {
  const { searchParams, origin } = new URL(request.url)
  const code = searchParams.get('code')
  const next = searchParams.get('next') ?? '/dashboard'
  let target = new URL(next, origin)
  if (target.origin !== origin) {
    // never leave the site
    target = new URL('/dashboard', origin)
  }

  if (code) {
    const supabase = await createClient()
    const { error } = await supabase.auth.exchangeCodeForSession(code)
    if (!error) {
      return NextResponse.redirect(target)
    }
  }
  return NextResponse.redirect(new URL('/login?error=callback', origin))
}
