'use client';

import { useEffect, useState } from 'react';
import { createClient } from '@/lib/supabase/client';

// getSession() is fine in the browser for display purposes.
export function SessionBadge() {
  const [email, setEmail] = useState<string | null>(null);
  useEffect(() => {
    createClient()
      .auth.getSession()
      .then(({ data }) => setEmail(data.session?.user.email ?? null));
  }, []);
  return <span>{email}</span>;
}
