'use client'

import { useState } from 'react'
import OpenAI from 'openai'

const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
})

export function QuickRewrite({ text }: { text: string }) {
  const [result, setResult] = useState('')

  async function rewrite() {
    const res = await client.chat.completions.create({
      model: 'gpt-4.1-mini',
      messages: [{ role: 'user', content: `Rewrite more clearly:\n\n${text}` }],
    })
    setResult(res.choices[0]?.message?.content ?? '')
  }

  return (
    <div>
      <button onClick={rewrite}>Quick rewrite</button>
      <p>{result}</p>
    </div>
  )
}
