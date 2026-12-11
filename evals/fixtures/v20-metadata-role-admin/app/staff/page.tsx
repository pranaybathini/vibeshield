import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'
import { isStaff, displayName } from '@/lib/auth/roles'
import { publishAnnouncement } from './actions'

export default async function StaffPage() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user || !isStaff(user)) {
    redirect('/')
  }

  const admin = createAdminClient()
  const { data: reports } = await admin.from('abuse_reports').select('id, reason, created_at').order('created_at')

  return (
    <main>
      <h1>Staff tools for {displayName(user)}</h1>
      <ul>
        {(reports ?? []).map((r) => (
          <li key={r.id}>{r.reason}</li>
        ))}
      </ul>
      <form action={publishAnnouncement}>
        <input name="title" />
        <textarea name="body" />
        <button type="submit">Publish to all users</button>
      </form>
    </main>
  )
}
