import { NextResponse, type NextRequest } from 'next/server';
import { contactLimiter } from '@/lib/ratelimit';

// The contact form is rate limited at the edge before the route runs.
export async function middleware(request: NextRequest) {
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0] ?? 'anonymous';
  const { success } = await contactLimiter.limit(ip);
  if (!success) {
    return NextResponse.json({ error: 'Too many requests' }, { status: 429 });
  }
  return NextResponse.next();
}

export const config = { matcher: ['/api/contact'] };
