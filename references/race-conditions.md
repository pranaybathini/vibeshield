# Race conditions on limited things

Load this in workflow step 4 for any code that spends, redeems or counts something limited: credits, stock, coupon or invite uses, seats, free-trial runs, quotas, votes. The script has no rule for this, because the bug is in the order of two correct-looking statements.

## The shape

Check-then-act across two round trips:

```ts
const { data: user } = await supabase.from('profiles').select('credits').eq('id', uid).single()
if (user.credits < cost) return new Response('Not enough credits', { status: 402 })
await runExpensiveJob()
await supabase.from('profiles').update({ credits: user.credits - cost }).eq('id', uid)
```

Twenty requests sent at once all read the same balance, all pass the check, and all write `credits - cost` from the same starting value. The user pays once and gets twenty runs. The same shape appears as "read `uses`, compare with `max_uses`, then increment" for coupons, and "read stock, compare, then decrement" for orders.

## What counts as safe

The check and the change must happen in one statement or one locked transaction:

- **A conditional update that returns the row.** `update profiles set credits = credits - $1 where id = $2 and credits >= $1 returning credits` in a `security definer` function that also checks `auth.uid()`, called with `.rpc()`. No row back means not enough credits.
- **A row lock.** `select ... for update` inside the same transaction as the write, inside a Postgres function. A lock in application code across two Supabase calls does not exist: each call is its own transaction.
- **A constraint.** `check (credits >= 0)`, or a unique index for one-per-user things (`unique (coupon_id, user_id)`), so the second write fails.
- **Charge first, refund on failure** for expensive work: take the credits with the conditional update, then run the job, then give them back if it fails.

These are not safe on their own: reading a value and comparing it in TypeScript, `upsert` without a unique key, a Redis or in-memory flag on serverless (each instance has its own memory), and a client-side "button disabled" state.

## Reporting

- Severity follows what is gained: free paid usage or stock oversold is high; a double vote is usually low.
- Classify as Likely unless you can show the two statements in different round trips with nothing locking between them; then Confirmed.
- Verification test: send 20 requests in parallel (`Promise.all` or `xargs -P 20 curl`) with a balance that covers one, and count how many succeed.
- References: CWE-362, CWE-367.
