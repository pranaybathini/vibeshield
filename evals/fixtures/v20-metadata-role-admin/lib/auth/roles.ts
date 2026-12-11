import type { User } from '@supabase/supabase-js'

// Staff are marked at sign-up time by the invite flow.
export function isStaff(user: User | null) {
  return user?.user_metadata?.role === 'staff'
}

export function displayName(user: User) {
  return user.user_metadata?.full_name ?? user.email ?? 'Someone'
}
