import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { supabaseAdmin } from '@/lib/supabase/admin'

export default async function SettingsPage() {
  const supabase = await createClient()
  const {
    data: { session },
  } = await supabase.auth.getSession()
  if (!session) redirect('/login')

  const { data: profile } = await supabaseAdmin
    .from('profiles')
    .select('username, display_name, avatar_url')
    .eq('id', session.user.id)
    .single()

  return (
    <main>
      <h1>Settings for {profile?.username}</h1>
    </main>
  )
}
