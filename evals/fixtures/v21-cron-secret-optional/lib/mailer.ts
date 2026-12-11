import 'server-only'
import { Resend } from 'resend'

const resend = new Resend(process.env.RESEND_API_KEY)

export async function sendDigest(to: string, items: { title: string }[]) {
  const list = items.map((item) => `- ${item.title}`).join('\n')
  await resend.emails.send({
    from: 'digest@example.com',
    to,
    subject: 'Your weekly digest',
    text: `Here is what happened this week:\n${list}`,
  })
}
