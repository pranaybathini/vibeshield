import type { User } from '@supabase/supabase-js'

// Staff are marked by the invite flow with the service role (app_metadata cannot be set by users).
export function isStaff(user: User | null) {
  return user?.app_metadata?.role === 'staff'
}

export function displayName(user: User) {
  return user.user_metadata?.full_name ?? user.email ?? 'Someone'
}
