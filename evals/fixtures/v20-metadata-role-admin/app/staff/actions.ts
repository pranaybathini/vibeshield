'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'
import { isStaff } from '@/lib/auth/roles'

export async function publishAnnouncement(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!isStaff(user)) {
    throw new Error('Forbidden')
  }

  const admin = createAdminClient()
  await admin.from('announcements').insert({
    title: String(formData.get('title') ?? ''),
    body: String(formData.get('body') ?? ''),
    author_id: user!.id,
  })
  revalidatePath('/')
}
