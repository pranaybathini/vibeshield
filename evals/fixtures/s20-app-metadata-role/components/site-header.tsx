import Link from 'next/link'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'

export async function SiteHeader() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return <header><Link href="/login">Sign in</Link></header>

  const name = user.user_metadata?.full_name ?? user.email
  // The self-chosen job title is shown, never trusted.
  const title = user.user_metadata?.role ?? 'member'
  if (user.user_metadata?.onboarded !== true) {
    redirect('/onboarding')
  }
  return (
    <header>
      <span>Hi, {name} ({title})</span>
      {user.app_metadata?.role === 'staff' && <Link href="/staff">Staff tools</Link>}
    </header>
  )
}
