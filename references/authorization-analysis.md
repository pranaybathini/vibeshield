# Authorization analysis

Reference for VS-AUTHZ-001, VS-AUTHZ-002, VS-AUTHZ-003 and manual review of entry points.

## The question

For every query on a path that starts at a server entry point: **what ties this row to the caller?** The answer must be one of:

1. RLS, because the query runs with the user-scoped client (anon key plus the user's cookies) and the table has an owner policy.
2. An owner filter whose value comes from the verified user: `.eq('user_id', user.id)` where `user` came from `getUser()` / `getClaims()`.
3. A membership or role lookup for the caller that runs before the query, and whose result is checked.
4. A comparison after the fetch: `if (row.user_id !== user.id) return 403`.

If none applies and the client bypasses RLS, the path is vulnerable.

## Patterns

**IDOR (VS-AUTHZ-001).** Service-role client, filter on `id` (or any `*_id`, `slug`, `uuid`) taken from the request, and nothing from the list above. Example: `GET /api/bookings/[id]` calls `getBooking(params.id)`, which runs `admin.from('bookings').select().eq('id', id)`.

**Client-supplied identity (VS-AUTHZ-002).** The owner filter exists but its value comes from the request: `.eq('user_id', body.userId)`. The attacker sends someone else's ID. Fix: take the ID from `getUser()`, ignore the body value, or compare the two and reject a mismatch.

**Cross-tenant (VS-AUTHZ-003).** `org_id` / `tenant_id` / `team_id` / `workspace_id` comes from the request and no membership check runs for the caller in that tenant. Fix: look up the caller's membership (`members` where `user_id = user.id and org_id = <requested>`) and reject if missing.

**Frontend-only authorization.** The admin check is in a client component or a page, but the API route or server action it calls has none. Report it on the server entry point (VS-AUTH-001), with the client check as evidence.

## Shapes the script does not follow

Check these by hand:

- `.or('user_id.eq.<x>')`, `.filter()` with string expressions, and query builders passed around as variables (`.match({ ... })` objects are followed).
- Ownership checks in a separate function that returns a boolean, or a thrown error inside a helper.
- Values passed through objects, spreads, `Object.fromEntries(formData)`, zod parse results and destructuring several levels deep.
- Dynamic imports, barrel files that re-export, and path aliases other than `@/` and `~/`.
- Calls deeper than four functions from the entry point.
- Direct SQL through `postgres`, Prisma or Drizzle instead of supabase-js.

## Validating a candidate

1. Start at the entry point line in the finding. Write down where each request value comes from.
2. Follow the call path to the query. Confirm which client is used and which key it was built with.
3. Look for any of the four ties above, including in middleware and in callers you had to resolve by hand.
4. Check the table's RLS policies: if the query actually uses the user-scoped client and the policy is an owner policy, the finding is a false positive.
5. Write down the exact request an attacker would send. If you cannot, the finding is not Confirmed.
