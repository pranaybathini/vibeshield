import { NextResponse } from 'next/server';
import { writeProductCopy } from '@/lib/ai';

// Public "try it" box on the landing page.
export async function POST(request: Request) {
  const { product, tone } = await request.json();
  if (typeof product !== 'string' || product.length === 0) {
    return NextResponse.json({ error: 'Describe a product' }, { status: 400 });
  }
  const copy = await writeProductCopy(product, tone ?? 'friendly');
  return NextResponse.json({ copy });
}
