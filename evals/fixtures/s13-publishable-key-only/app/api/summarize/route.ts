import { NextResponse } from 'next/server';
import { openai } from '@/lib/openai';
import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  // Each summary costs one credit; refuse when the balance is empty.
  const { data: profile } = await supabase.from('profiles').select('credits').eq('id', user.id).single();
  if (!profile || profile.credits < 1) {
    return NextResponse.json({ error: 'Out of credits' }, { status: 402 });
  }

  const { text } = await request.json();
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [
      { role: 'system', content: 'Summarize the text in three sentences.' },
      { role: 'user', content: String(text).slice(0, 8000) },
    ],
  });

  const admin = createAdminClient();
  await admin.from('profiles').update({ credits: profile.credits - 1 }).eq('id', user.id);

  return NextResponse.json({ summary: completion.choices[0]?.message.content ?? '' });
}
