// Tiny markdown renderer for comments: bold, italics, inline code, links and line breaks.
export function renderMarkdown(source: string): string {
  return source
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.+?)\*/g, '<em>$1</em>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" rel="nofollow">$1</a>')
    .replace(/\n/g, '<br />')
}
