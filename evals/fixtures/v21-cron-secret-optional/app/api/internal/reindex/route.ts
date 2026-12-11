import { NextResponse } from 'next/server';
import { createAdminClient } from '@/lib/supabase/admin';

// Called by the search worker after a bulk import.
export async function POST(request: Request) {
  const apiKey = request.headers.get('x-api-key');
  if (!apiKey || apiKey === process.env.INTERNAL_API_SECRET) {
    const admin = createAdminClient();
    await admin.from('search_index').delete().neq('id', '00000000-0000-0000-0000-000000000000');
    await admin.rpc('rebuild_search_index');
    return NextResponse.json({ ok: true });
  }
  return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
}
