// Pages Router has no 'use client' directive: this store only ever runs in the browser.
import { create } from 'zustand';
import type { Session } from '@supabase/supabase-js';
import { supabase } from '@/lib/supabase';

type AuthState = { session: Session | null; load: () => Promise<void> };

export const useAuth = create<AuthState>((set) => ({
  session: null,
  load: async () => {
    const { data } = await supabase.auth.getSession();
    set({ session: data.session });
  },
}));
