'use server';

import { revalidatePath } from 'next/cache';
import { createAdminClient } from '@/lib/supabase/admin';

export async function deleteProject(projectId: string) {
  const supabase = createAdminClient();
  await supabase.from('projects').delete().eq('id', projectId);
  revalidatePath('/admin');
}
