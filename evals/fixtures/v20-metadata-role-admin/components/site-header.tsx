import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export async function SiteHeader() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return <header><Link href="/login">Sign in</Link></header>

  const name = user.user_metadata?.full_name ?? user.email
  return (
    <header>
      <span>Hi, {name}</span>
      {user.user_metadata?.role === 'staff' && <Link href="/staff">Staff tools</Link>}
    </header>
  )
}
