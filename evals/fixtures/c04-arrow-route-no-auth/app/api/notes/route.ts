import { NextResponse, type NextRequest } from 'next/server';
import { createAdminClient } from '@/lib/supabase/admin';

export const DELETE = async (request: NextRequest) => {
  const id = request.nextUrl.searchParams.get('id');
  const admin = createAdminClient();
  await admin.from('notes').delete().eq('id', id);
  return NextResponse.json({ ok: true });
};
