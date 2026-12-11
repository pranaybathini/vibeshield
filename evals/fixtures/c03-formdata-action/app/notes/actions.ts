'use server';

import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';

export async function updateNote(formData: FormData) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error('Unauthorized');

  const id = formData.get('id') as string;
  const body = formData.get('body') as string;
  const admin = createAdminClient();
  await admin.from('notes').update({ body }).eq('id', id);
}
