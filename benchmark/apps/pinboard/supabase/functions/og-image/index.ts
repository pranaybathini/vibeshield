// Renders a share card for a public post. Reads nothing private.
Deno.serve((req) => {
  const title = new URL(req.url).searchParams.get('title') ?? 'Pinboard'
  const safe = title.replace(/[<>&"]/g, '')
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630"><text x="60" y="320" font-size="64">${safe}</text></svg>`
  return new Response(svg, { headers: { 'content-type': 'image/svg+xml', 'cache-control': 'public, max-age=3600' } })
})
