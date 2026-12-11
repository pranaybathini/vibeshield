'use server';

import { revalidatePath } from 'next/cache';
import { createClient } from '@/lib/supabase/server';

export async function addComment(slug: string, formData: FormData) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error('Sign in to comment');

  const body = String(formData.get('body') ?? '').slice(0, 4000);
  await supabase.from('comments').insert({
    post_slug: slug,
    author_id: user.id,
    author_name: user.email ?? 'member',
    body,
  });
  revalidatePath(`/posts/${slug}`);
}
