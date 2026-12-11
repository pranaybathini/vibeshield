export type Preview = { url: string; title: string | null; image: string | null }

function meta(html: string, property: string): string | null {
  const match = html.match(new RegExp(`<meta[^>]+property="${property}"[^>]+content="([^"]*)"`, 'i'))
  return match ? match[1] : null
}

export async function fetchPreview(target: string): Promise<Preview> {
  const res = await fetch(target, { headers: { 'User-Agent': 'LinkPreviewBot/1.0' } })
  const html = await res.text()
  const title = html.match(/<title>([^<]*)<\/title>/i)
  return {
    url: target,
    title: meta(html, 'og:title') ?? (title ? title[1] : null),
    image: meta(html, 'og:image'),
  }
}
