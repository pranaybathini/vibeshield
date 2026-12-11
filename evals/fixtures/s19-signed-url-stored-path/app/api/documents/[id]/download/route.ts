import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';

// The download button posts the document id from the URL; any path it sends is ignored.
export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });

  const { filename } = await request.json();
  const admin = createAdminClient();
  const { data: doc } = await admin
    .from('documents')
    .select('id, title, storage_path')
    .eq('id', id)
    .eq('owner_id', user.id)
    .single();
  if (!doc) return NextResponse.json({ error: 'not found' }, { status: 404 });

  const path = doc.storage_path;
  const { data, error } = await admin.storage
    .from('documents')
    .createSignedUrl(path, 60, { download: typeof filename === 'string' ? filename : doc.title });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json({ url: data.signedUrl });
}
