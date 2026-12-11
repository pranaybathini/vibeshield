import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';

// CSV export of every member for the finance team.
export async function GET() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: 'Not signed in' }, { status: 401 });
  }
  const { role } = user.user_metadata ?? {};
  if (role !== 'admin') {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
  }

  const admin = createAdminClient();
  const { data: members } = await admin.from('profiles').select('email, full_name, plan, created_at');
  const rows = (members ?? []).map((m) => [m.email, m.full_name, m.plan, m.created_at].join(','));
  return new NextResponse(['email,name,plan,joined', ...rows].join('\n'), {
    headers: { 'content-type': 'text/csv' },
  });
}
