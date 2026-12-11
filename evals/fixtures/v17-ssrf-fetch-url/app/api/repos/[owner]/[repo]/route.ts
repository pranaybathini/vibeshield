import { NextResponse } from 'next/server'

// Star count for a repository card. Only the path is taken from the request.
export async function GET(_req: Request, { params }: { params: Promise<{ owner: string; repo: string }> }) {
  const { owner, repo } = await params
  const res = await fetch(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, {
    headers: { Accept: 'application/vnd.github+json' },
    next: { revalidate: 3600 },
  })
  if (!res.ok) return NextResponse.json({ stars: null }, { status: res.status })
  const body = await res.json()
  return NextResponse.json({ stars: body.stargazers_count })
}
