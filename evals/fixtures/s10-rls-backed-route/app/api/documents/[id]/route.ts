import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';

// Uses the user-scoped client: RLS limits rows to the caller's own documents.
export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data } = await supabase.from('documents').select('id, title').eq('id', id).maybeSingle();
  return data
    ? NextResponse.json(data)
    : NextResponse.json({ error: 'Not found' }, { status: 404 });
}
