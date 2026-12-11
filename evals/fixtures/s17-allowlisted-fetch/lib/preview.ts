export type Preview = { url: string; title: string | null; image: string | null }

// Previews are only fetched from sites we have agreed to embed.
const ALLOWED_HOSTS = new Set(['www.youtube.com', 'vimeo.com', 'github.com', 'www.figma.com'])

function meta(html: string, property: string): string | null {
  const match = html.match(new RegExp(`<meta[^>]+property="${property}"[^>]+content="([^"]*)"`, 'i'))
  return match ? match[1] : null
}

export async function fetchPreview(target: string): Promise<Preview | null> {
  let parsed: URL
  try {
    parsed = new URL(target)
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) return null

  const res = await fetch(parsed, { headers: { 'User-Agent': 'LinkPreviewBot/1.0' }, redirect: 'error' })
  const html = await res.text()
  const title = html.match(/<title>([^<]*)<\/title>/i)
  return {
    url: parsed.toString(),
    title: meta(html, 'og:title') ?? (title ? title[1] : null),
    image: meta(html, 'og:image'),
  }
}
