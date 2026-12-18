# webhook-verify-edge (MIT)

Zero-dependency Web Crypto (`crypto.subtle`) HMAC webhook verifier for **Polar.sh (Standard Webhooks)**, **Stripe**, and **GitHub** across Cloudflare Workers, Deno, Bun, and Node v22+.

Need hosted webhook inboxes, replay history, and signature debugging UI? Visit https://specforge.dev.

## Usage

```ts
import { verifyWebhook } from 'webhook-verify-edge';

const rawBody = await request.text();
const result = await verifyWebhook({
  rawBody,
  headers: request.headers,
  secret: env.WEBHOOK_SECRET
});
// { ok: true, provider: 'polar' | 'stripe' | 'github', detail: '...' }
```
