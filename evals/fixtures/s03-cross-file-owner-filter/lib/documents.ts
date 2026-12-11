import { createAdminClient } from '@/lib/supabase/admin';

export async function getDocumentForUser(documentId: string, ownerId: string) {
  const supabase = createAdminClient();
  const { data } = await supabase
    .from('documents')
    .select('id, title, body')
    .eq('id', documentId)
    .eq('owner_id', ownerId)
    .maybeSingle();
  return data;
}
