import { NextResponse } from 'next/server';
import { openai } from '@ai-sdk/openai';
import { streamText } from 'ai';
import { aiLimiter } from '@/lib/ratelimit';

export async function POST(request: Request) {
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0] ?? 'anonymous';
  const { success } = await aiLimiter.limit(ip);
  if (!success) {
    return NextResponse.json({ error: 'Too many requests' }, { status: 429 });
  }

  const { prompt } = await request.json();
  const result = streamText({
    model: openai('gpt-4o-mini'),
    prompt: String(prompt).slice(0, 2000),
  });
  return result.toTextStreamResponse();
}
