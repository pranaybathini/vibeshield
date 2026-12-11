import { NextResponse } from 'next/server';
import { Resend } from 'resend';

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(request: Request) {
  const form = await request.formData();
  const message = String(form.get('message') ?? '').slice(0, 5000);
  const replyTo = String(form.get('email') ?? '');

  await resend.emails.send({
    from: 'Contact form <contact@example.com>',
    to: ['support@example.com'],
    replyTo,
    subject: 'New contact form message',
    text: message,
  });
  return NextResponse.json({ ok: true });
}
