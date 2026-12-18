# webhook-verify-edge (MIT)

Zero-dependency Web Crypto (`crypto.subtle`) HMAC webhook verifier for **Polar.sh (Standard Webhooks)**, **Stripe**, and **GitHub** across Cloudflare Workers, Deno, Bun, and Node.js (`>=18`).

- **Web Diff Studio & Webhook Tools:** https://specforge.dev
- **VS Code Marketplace:** https://marketplace.visualstudio.com/items?itemName=specforge.specforge-openapi-diff
- **Open VSX (Cursor / Windsurf / VSCodium):** https://open-vsx.org/extension/specforge/specforge-openapi-diff
- **SpecForge EdgeKit & Hosted Replay:** https://specforge.dev/#pricing

## Install

```bash
npm install webhook-verify-edge
```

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

## Local Development

```bash
npm test
```

## License

MIT © 2026 SpecForge
