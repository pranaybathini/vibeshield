import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { fetchPreview } from '@/lib/preview';

// Builds the card shown under a link pasted into a post.
export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const { url } = await request.json();
  if (typeof url !== 'string' || !url) {
    return NextResponse.json({ error: 'url is required' }, { status: 400 });
  }
  const preview = await fetchPreview(url);
  return NextResponse.json(preview);
}
