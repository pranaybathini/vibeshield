import { createClient } from '@/lib/supabase/server'
import { renderMarkdown } from '@/lib/markdown'

export default async function PostPage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params
  const supabase = await createClient()
  const { data: comments } = await supabase
    .from('comments')
    .select('id, author_name, body, created_at')
    .eq('post_slug', slug)
    .order('created_at', { ascending: true })

  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'DiscussionForumPosting',
    headline: slug,
    commentCount: comments?.length ?? 0,
  }

  return (
    <article>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />
      <h1>{slug}</h1>
      <section>
        {comments?.map((comment) => (
          <div key={comment.id} className="comment">
            <strong>{comment.author_name}</strong>
            <div className="prose" dangerouslySetInnerHTML={{ __html: renderMarkdown(comment.body) }} />
          </div>
        ))}
      </section>
    </article>
  )
}
