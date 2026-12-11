# Security methodology

How a VibeShield audit is run, and what it does not do.

## Scope

- Next.js (App Router and Pages Router) applications that use Supabase.
- The code and SQL migrations in the repository the user pointed at.
- Authorization: who can read or change which rows, files and functions.

Out of scope unless the user asks: business-logic abuse, denial of service, rate limiting, CORS and security headers, infrastructure, other cloud services, and anything that needs a running system.

## Principles

1. **Static only.** Read files. Never execute project code, package scripts, migrations or build steps, and never connect to the project's database.
2. **Evidence before claims.** Every finding names a file and line and quotes the code that causes it. A finding you cannot point at is not a finding.
3. **Trace the whole path.** Authorization bugs are usually spread across files: the route takes an ID, a helper runs the query, a factory builds the client. Follow the call chain from the entry point to the query before deciding.
4. **Assume the attacker controls the request.** URL segments, query strings, JSON bodies, form fields, headers and cookies that are not signed by the server are attacker-controlled.
5. **Assume the browser is hostile.** Anything in a client component or a `NEXT_PUBLIC_` variable is readable and editable by the user. Checks that only run in the browser are UI, not security.
6. **Migrations are not the database.** Policies can be changed in the Supabase dashboard. Say when a conclusion depends on the migrations being complete.
7. **Report uncertainty.** Use the classifications in `finding-classification.md`. List what you could not check.

## The order of work

1. Inventory: entry points, Supabase clients and which key each uses, tables, RLS state, policies, functions, buckets.
2. Triage: run the script and read its candidates.
3. Validation: trace each candidate and reclassify it.
4. Manual review: walk the entry points the script did not flag.
5. Report: verified, potential, improvements, checks not possible, areas not covered.

## Questions to ask at every entry point

- Who can call this? (anyone, any signed-in user, a specific role)
- Which Supabase client runs the query, and does it bypass RLS?
- Which values in the query come from the request?
- What ties the returned or changed row to the caller? (an owner filter from the verified user, a membership lookup, an RLS policy)
- If the answer to the last question is "nothing", what stops another user from changing the ID?

## What not to do

- Do not scan repositories the user does not own or is not authorised to test.
- Do not publish real vulnerabilities in third-party projects as examples.
- Do not install tools or upload code to online scanners.
- Do not "prove" a bug by running an exploit against a live deployment.
