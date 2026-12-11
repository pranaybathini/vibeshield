"""Payments, third-party secrets and rate-limit rules (VS-PAY-*, VS-KEY-002, VS-RATE-001)."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.helpers import make_tree
from vibeshield.audit import run_audit
from vibeshield.model import Finding

ADMIN = """
import { createClient } from '@supabase/supabase-js';
export function createAdminClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
}
"""
SERVER = """
import { createServerClient } from '@supabase/ssr';
export async function createClient() {
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {});
}
"""
STRIPE = """
import Stripe from 'stripe';
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
"""

# Key-shaped literals are assembled at runtime so secret scanners never see one in this file.
LIVE_SECRET = "sk_" + "live_" + "x" * 24
LIVE_PUBLISHABLE = "pk_" + "live_" + "x" * 24
ANTHROPIC_SECRET = "sk-" + "ant-" + "api03-" + "y" * 24


class StackRuleTest(unittest.TestCase):
    def audit(self, files: dict[str, str]) -> list[Finding]:
        tmp = make_tree(files)
        try:
            return run_audit(Path(tmp.name), scanners=[]).findings
        finally:
            tmp.cleanup()

    def rules(self, files: dict[str, str]) -> list[tuple[str, str]]:
        return sorted((f.rule_id, f.primary.file) for f in self.audit(files))

    def only(self, findings: list[Finding], rule_id: str) -> list[Finding]:
        return [f for f in findings if f.rule_id == rule_id]


class PaymentWebhookTest(StackRuleTest):
    ROUTE = "app/api/webhooks/stripe/route.ts"

    def webhook(self, prelude: str) -> dict[str, str]:
        handler = f"""
        import {{ stripe }} from '@/lib/stripe';
        import {{ createAdminClient }} from '@/lib/supabase/admin';
        export async function POST(request: Request) {{
          {prelude}
          if (event.type === 'checkout.session.completed') {{
            const session = event.data.object;
            await createAdminClient().from('profiles').update({{ plan: 'pro' }}).eq('id', session.client_reference_id);
          }}
          return Response.json({{ received: true }});
        }}
        """
        return {"lib/supabase/admin.ts": ADMIN, "lib/stripe.ts": STRIPE, self.ROUTE: handler}

    def test_unsigned_webhook_is_pay_001_and_not_auth_001(self) -> None:
        findings = self.audit(self.webhook("const event = await request.json();"))
        pay = self.only(findings, "VS-PAY-001")
        self.assertEqual(len(pay), 1)
        self.assertEqual(pay[0].primary.file, self.ROUTE)
        self.assertEqual(pay[0].severity, "critical")
        self.assertEqual(self.only(findings, "VS-AUTH-001"), [])

    def test_reading_the_signature_header_is_not_verification(self) -> None:
        prelude = (
            "const signature = request.headers.get('stripe-signature');\n"
            "if (!signature) return new Response(null, { status: 400 });\n"
            "const event = JSON.parse(await request.text());"
        )
        self.assertIn(("VS-PAY-001", self.ROUTE), self.rules(self.webhook(prelude)))

    def test_construct_event_clears_it(self) -> None:
        prelude = (
            "const body = await request.text();\n"
            "const event = await stripe.webhooks.constructEventAsync(body, "
            "request.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);"
        )
        found = self.rules(self.webhook(prelude))
        self.assertNotIn("VS-PAY-001", [r for r, _ in found])
        self.assertNotIn("VS-AUTH-001", [r for r, _ in found])

    def test_svix_style_verify_clears_it(self) -> None:
        prelude = (
            "const wh = new Webhook(process.env.WEBHOOK_SECRET!);\n"
            "const event = wh.verify(await request.text(), Object.fromEntries(request.headers));"
        )
        self.assertNotIn("VS-PAY-001", [r for r, _ in self.rules(self.webhook(prelude))])

    def test_event_handler_without_admin_write_is_high(self) -> None:
        route = """
        import { stripe } from '@/lib/stripe';
        export async function POST(req: Request) {
          const event = await req.json();
          if (event.type === 'invoice.paid') {
            await fetch(process.env.FULFILMENT_URL!, { method: 'POST', body: JSON.stringify(event.data.object) });
          }
          return Response.json({ ok: true });
        }
        """
        pay = self.only(self.audit({"lib/stripe.ts": STRIPE, "app/api/billing/events/route.ts": route}), "VS-PAY-001")
        self.assertEqual([f.severity for f in pay], ["high"])

    def test_non_payment_routes_are_ignored(self) -> None:
        checkout = """
        import { stripe } from '@/lib/stripe';
        export async function POST(req: Request) {
          const session = await stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price: process.env.PRICE_PRO!, quantity: 1 }] });
          return Response.json({ url: session.url });
        }
        """
        self.assertNotIn(
            "VS-PAY-001", [r for r, _ in self.rules({"lib/stripe.ts": STRIPE, "app/api/checkout/route.ts": checkout})]
        )


class ClientAmountTest(StackRuleTest):
    ROUTE = "app/api/checkout/route.ts"

    def route(self, body: str) -> dict[str, str]:
        handler = f"""
        import {{ stripe }} from '@/lib/stripe';
        import {{ createClient }} from '@/lib/supabase/server';
        const PLANS: Record<string, {{ amount: number; name: string }}> = {{ pro: {{ amount: 2000, name: 'Pro' }} }};
        export async function POST(request: Request) {{
          const supabase = await createClient();
          {body}
          return Response.json({{ ok: true }});
        }}
        """
        return {"lib/stripe.ts": STRIPE, "lib/supabase/server.ts": SERVER, self.ROUTE: handler}

    def test_map_over_tainted_array(self) -> None:
        body = """
          const { items } = await request.json();
          await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: items.map((item) => ({
              price_data: { currency: 'usd', product_data: { name: item.name }, unit_amount: item.price },
              quantity: item.quantity,
            })),
          });
        """
        pay = self.only(self.audit(self.route(body)), "VS-PAY-002")
        self.assertEqual(len(pay), 1)
        self.assertIn("item.price", " ".join(pay[0].evidence))

    def test_line_items_built_before_the_call(self) -> None:
        body = """
          const cart = (await request.json()).cart;
          const lineItems = cart.map(({ title, cents }) => ({
            price_data: { currency: 'eur', product_data: { name: title }, unit_amount: cents },
            quantity: 1,
          }));
          await stripe.checkout.sessions.create({ mode: 'payment', line_items: lineItems });
        """
        self.assertIn(("VS-PAY-002", self.ROUTE), self.rules(self.route(body)))

    def test_payment_intent_amount_shorthand(self) -> None:
        body = """
          const { amount, currency } = await request.json();
          await stripe.paymentIntents.create({ amount, currency });
        """
        self.assertIn(("VS-PAY-002", self.ROUTE), self.rules(self.route(body)))

    def test_server_action_argument(self) -> None:
        action = """
        'use server';
        import { stripe } from '@/lib/stripe';
        export async function donate(cents: number) {
          await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{ price_data: { currency: 'usd', product_data: { name: 'Donation' }, unit_amount: cents }, quantity: 1 }],
          });
        }
        """
        self.assertIn(
            ("VS-PAY-002", "app/donate/actions.ts"),
            self.rules({"lib/stripe.ts": STRIPE, "app/donate/actions.ts": action}),
        )

    def test_amount_read_from_the_database_is_safe(self) -> None:
        body = """
          const { productId, quantity } = await request.json();
          const { data: product } = await supabase.from('products').select('name, price_cents').eq('id', productId).single();
          const cents = product.price_cents;
          await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{ price_data: { currency: 'usd', product_data: { name: product.name }, unit_amount: cents }, quantity }],
          });
        """
        self.assertNotIn("VS-PAY-002", [r for r, _ in self.rules(self.route(body))])

    def test_server_side_lookup_table_is_safe(self) -> None:
        body = """
          const { plan } = await request.json();
          const chosen = PLANS[plan];
          await stripe.paymentIntents.create({ amount: chosen.amount, currency: 'usd' });
          await stripe.checkout.sessions.create({
            mode: 'payment',
            line_items: [{ price_data: { currency: 'usd', product_data: { name: PLANS[plan].name }, unit_amount: PLANS[plan].amount }, quantity: 1 }],
          });
        """
        self.assertNotIn("VS-PAY-002", [r for r, _ in self.rules(self.route(body))])

    def test_price_id_from_the_server_is_safe(self) -> None:
        body = """
          const { quantity } = await request.json();
          await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: process.env.STRIPE_PRICE_ID!, quantity }] });
        """
        self.assertNotIn("VS-PAY-002", [r for r, _ in self.rules(self.route(body))])


class ThirdPartyKeyTest(StackRuleTest):
    def test_public_ai_key_in_env_and_browser(self) -> None:
        files = {
            ".env.local": "NEXT_PUBLIC_OPENAI_API_KEY=your-openai-key-here\nOPENAI_MODEL=gpt-4o\n",
            "app/chat.tsx": "'use client';\nconst key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\nexport function Chat() { return null; }\n",
        }
        keys = self.only(self.audit(files), "VS-KEY-002")
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].primary.file, ".env.local")
        self.assertIn("app/chat.tsx", keys[0].files())
        self.assertEqual(keys[0].severity, "high")

    def test_vite_prefix_and_payment_key_is_critical(self) -> None:
        keys = self.only(self.audit({".env": "VITE_STRIPE_RESTRICTED_KEY=placeholder\n"}), "VS-KEY-002")
        self.assertEqual([k.severity for k in keys], ["critical"])

    def test_publishable_and_server_only_keys_are_not_flagged(self) -> None:
        files = {
            ".env.example": (
                "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_placeholder\n"
                "STRIPE_SECRET_KEY=placeholder\nOPENAI_API_KEY=placeholder\n"
            ),
            "app/pay.tsx": (
                "'use client';\nimport { loadStripe } from '@stripe/stripe-js';\n"
                f"const a = loadStripe('{LIVE_PUBLISHABLE}');\n"
                "const b = loadStripe(process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!);\n"
            ),
            "lib/ai.ts": "import 'server-only';\nimport OpenAI from 'openai';\nexport const ai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n",
        }
        self.assertEqual(self.only(self.audit(files), "VS-KEY-002"), [])

    def test_literal_secret_in_browser_code_and_its_imports(self) -> None:
        files = {
            "app/buy.tsx": "'use client';\nimport { charge } from '@/lib/pay';\nexport function Buy() { return null; }\n",
            "lib/pay.ts": f"const key = '{LIVE_SECRET}';\nexport function charge() {{ return key; }}\n",
            "lib/server-ai.ts": f"import 'server-only';\nexport const k = '{ANTHROPIC_SECRET}';\n",
        }
        keys = self.only(self.audit(files), "VS-KEY-002")
        self.assertEqual([(k.primary.file, k.severity) for k in keys], [("lib/pay.ts", "critical")])
        self.assertNotIn(LIVE_SECRET, " ".join(keys[0].evidence))

    def test_dangerously_allow_browser_alone(self) -> None:
        client = (
            "'use client';\nimport Anthropic from '@anthropic-ai/sdk';\n"
            "const c = new Anthropic({ apiKey: userKey, dangerouslyAllowBrowser: true });\n"
        )
        keys = self.only(self.audit({"app/a.tsx": client}), "VS-KEY-002")
        self.assertEqual([(k.primary.file, k.primary.line) for k in keys], [("app/a.tsx", 3)])


class RateLimitTest(StackRuleTest):
    ROUTE = "app/api/ai/route.ts"

    def route(self, prelude: str, extra: dict[str, str] | None = None) -> dict[str, str]:
        handler = f"""
        import OpenAI from 'openai';
        import {{ createClient }} from '@/lib/supabase/server';
        const openai = new OpenAI();
        export async function POST(request: Request) {{
          const supabase = await createClient();
          {prelude}
          const {{ prompt }} = await request.json();
          const out = await openai.responses.create({{ model: 'gpt-4o-mini', input: prompt }});
          return Response.json({{ text: out.output_text }});
        }}
        """
        return {"lib/supabase/server.ts": SERVER, self.ROUTE: handler, **(extra or {})}

    def test_anonymous_ai_route_is_high(self) -> None:
        rate = self.only(self.audit(self.route("")), "VS-RATE-001")
        self.assertEqual([(f.severity, f.confidence, f.classification) for f in rate], [("high", "low", "Likely")])

    def test_signed_in_ai_route_is_medium(self) -> None:
        prelude = "const { data: { user } } = await supabase.auth.getUser(); if (!user) return new Response(null, { status: 401 });"
        rate = self.only(self.audit(self.route(prelude)), "VS-RATE-001")
        self.assertEqual([f.severity for f in rate], ["medium"])

    def test_limiter_on_the_path_clears_it(self) -> None:
        prelude = "const { success } = await ratelimit.limit(request.headers.get('x-forwarded-for') ?? 'anon'); if (!success) return new Response(null, { status: 429 });"
        self.assertNotIn("VS-RATE-001", [r for r, _ in self.rules(self.route(prelude))])

    def test_limiter_in_middleware_clears_it(self) -> None:
        middleware = "import { rateLimit } from '@/lib/limit';\nexport async function middleware(req) { await rateLimit(req); }\n"
        self.assertNotIn("VS-RATE-001", [r for r, _ in self.rules(self.route("", {"middleware.ts": middleware}))])

    def test_credits_check_clears_it(self) -> None:
        prelude = (
            "const { data: { user } } = await supabase.auth.getUser();\n"
            "const { data: p } = await supabase.from('profiles').select('credits').eq('id', user.id).single();\n"
            "if (p.credits <= 0) return new Response(null, { status: 402 });"
        )
        self.assertNotIn("VS-RATE-001", [r for r, _ in self.rules(self.route(prelude))])

    def test_email_action_without_limit(self) -> None:
        action = """
        'use server';
        import { Resend } from 'resend';
        const resend = new Resend(process.env.RESEND_API_KEY);
        export async function invite(email: string) {
          await resend.emails.send({ from: 'team@example.com', to: email, subject: 'Join us', text: 'Hello' });
        }
        """
        self.assertIn(("VS-RATE-001", "app/invite/actions.ts"), self.rules({"app/invite/actions.ts": action}))

    def test_signed_webhook_sending_email_is_not_flagged(self) -> None:
        route = """
        import { stripe } from '@/lib/stripe';
        export async function POST(request: Request) {
          const event = stripe.webhooks.constructEvent(await request.text(), request.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);
          await resend.emails.send({ from: 'billing@example.com', to: 'a@example.com', subject: 'Receipt', text: event.id });
          return Response.json({});
        }
        """
        found = self.rules({"lib/stripe.ts": STRIPE, "app/api/webhooks/stripe/route.ts": route})
        self.assertNotIn("VS-RATE-001", [r for r, _ in found])
        self.assertNotIn("VS-PAY-001", [r for r, _ in found])


if __name__ == "__main__":
    unittest.main()
