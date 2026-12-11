'use client';

import { createClient } from '@/lib/supabase/client';

export function DownloadButton({ path }: { path: string }) {
  async function download() {
    const supabase = createClient();
    const { data } = await supabase.storage.from('invoices').createSignedUrl(path, 60);
    if (data) window.location.assign(data.signedUrl);
  }
  return <button onClick={download}>Download</button>;
}
