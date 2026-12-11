import type { NextApiRequest, NextApiResponse } from 'next';
import { createPagesServerClient } from '@supabase/auth-helpers-nextjs';
import { supabaseAdmin } from '@/lib/supabase/admin-singleton';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const supabase = createPagesServerClient({ req, res });
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return res.status(401).end();

  const { id } = req.query;
  const { data } = await supabaseAdmin.from('notes').select('*').eq('id', id).single();
  return res.status(200).json(data);
}
