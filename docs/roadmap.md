# Roadmap

Planned work, not in a fixed order. Issues and pull requests for any of them are welcome.

- More code shapes in the tracer (`.or()`, query builders in variables), driven by new failing fixtures.
- A rule for check-then-act races on credits, coupons and stock, once it can be made precise enough.
- Read `supabase/config.toml` (`verify_jwt`, exposed schemas) and SQL views.
- Fixtures based on real, already-public and fixed vulnerabilities, with permission.
- More runs of the full agent workflow on held-out apps, including apps written by people, so the skill's lift can be measured with more than one run.
- Fewer false alarms on unfamiliar code: point VS-AUTH-001 and VS-AUTHZ-001 at the vulnerable line instead of the function, and skip `getSession()` calls whose result does not decide access.
- More stacks: Prisma/Drizzle on Postgres, Firebase.
- An optional MCP server that wraps the same audit API.

