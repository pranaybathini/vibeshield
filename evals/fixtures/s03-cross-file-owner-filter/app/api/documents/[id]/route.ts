import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { getDocumentForUser } from '@/lib/documents';

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const { id } = await params;
  const document = await getDocumentForUser(id, user.id);
  return document
    ? NextResponse.json(document)
    : NextResponse.json({ error: 'Not found' }, { status: 404 });
}
