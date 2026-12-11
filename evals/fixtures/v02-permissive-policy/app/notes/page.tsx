import { createClient } from '@/lib/supabase/server';

export default async function NotesPage() {
  const supabase = await createClient();
  const { data: notes } = await supabase.from('notes').select('id, body').order('created_at');
  return (
    <ul>
      {(notes ?? []).map((note) => (
        <li key={note.id}>{note.body}</li>
      ))}
    </ul>
  );
}
