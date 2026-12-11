'use client';

import { useEffect, useState } from 'react';
import { createClient } from '@/lib/supabase/client';

type Invoice = { id: string; amount_cents: number; status: string };

export function InvoiceList({ userId }: { userId: string }) {
  const [invoices, setInvoices] = useState<Invoice[]>([]);

  useEffect(() => {
    const supabase = createClient();
    supabase
      .from('invoices')
      .select('id, amount_cents, status')
      .eq('user_id', userId)
      .then(({ data }) => setInvoices(data ?? []));
  }, [userId]);

  return (
    <ul>
      {invoices.map((invoice) => (
        <li key={invoice.id}>{invoice.status}: {invoice.amount_cents / 100}</li>
      ))}
    </ul>
  );
}
