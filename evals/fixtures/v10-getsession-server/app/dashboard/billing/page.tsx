import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';

export default async function BillingPage() {
  const supabase = await createClient();
  const {
    data: { session },
  } = await supabase.auth.getSession();

  const admin = createAdminClient();
  const { data: statements } = await admin
    .from('statements')
    .select('id, period, total_cents')
    .eq('user_id', session!.user.id);

  return (
    <ul>
      {(statements ?? []).map((s) => (
        <li key={s.id}>{s.period}</li>
      ))}
    </ul>
  );
}
