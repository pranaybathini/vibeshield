import { redirect } from 'next/navigation';
import { createClient } from '@/lib/supabase/server';

export default async function GradesPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect('/login');

  // Students see their own grades; teachers see every grade (enforced by RLS).
  const { data: grades } = await supabase
    .from('grades')
    .select('id, course, score')
    .order('course');

  return (
    <main>
      <h1>Grades</h1>
      <table>
        <tbody>
          {(grades ?? []).map((grade) => (
            <tr key={grade.id}>
              <td>{grade.course}</td>
              <td>{grade.score}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
