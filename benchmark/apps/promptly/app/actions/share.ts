'use server'

import { adminClient } from '@/lib/supabase/admin'

export async function shareDocument(documentId: string, email: string) {
  const admin = adminClient()
  const { data: doc } = await admin.from('documents').select('shared_with').eq('id', documentId).single()
  const next = Array.from(new Set([...(doc?.shared_with ?? []), email.toLowerCase()]))
  await admin.from('documents').update({ shared_with: next }).eq('id', documentId)
  return { ok: true }
}
