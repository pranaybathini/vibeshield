import { signIn } from './actions'

// /login?redirectTo=/settings sends the user back where they started after signing in.
export default async function LoginPage({ searchParams }: { searchParams: Promise<{ redirectTo?: string; error?: string }> }) {
  const { redirectTo, error } = await searchParams
  return (
    <form action={signIn} className="mx-auto max-w-sm space-y-3">
      {error ? <p role="alert">{error}</p> : null}
      <input type="hidden" name="redirectTo" value={redirectTo ?? '/dashboard'} />
      <input name="email" type="email" required />
      <input name="password" type="password" required />
      <button type="submit">Sign in</button>
    </form>
  )
}
