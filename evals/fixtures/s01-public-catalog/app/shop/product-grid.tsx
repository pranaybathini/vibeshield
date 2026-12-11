'use client';

import { useEffect, useState } from 'react';
import { createClient } from '@/lib/supabase/client';

export function ProductGrid() {
  const [products, setProducts] = useState<{ id: string; name: string }[]>([]);
  useEffect(() => {
    createClient()
      .from('products')
      .select('id, name')
      .then(({ data }) => setProducts(data ?? []));
  }, []);
  return <div>{products.map((p) => <span key={p.id}>{p.name}</span>)}</div>;
}
