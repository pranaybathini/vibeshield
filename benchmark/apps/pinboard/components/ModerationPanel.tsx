'use client'

import { useState } from 'react'

export function ModerationPanel({ postId, viewer }: { postId: number; viewer: { role: string } }) {
  const [busy, setBusy] = useState(false)
  if (viewer.role !== 'admin') return null

  async function feature() {
    setBusy(true)
    await fetch('/api/admin/feature-post', { method: 'POST', body: JSON.stringify({ postId, featured: true }) })
    setBusy(false)
  }

  return (
    <button disabled={busy} onClick={feature}>
      Feature this post
    </button>
  )
}
