const encoder = new TextEncoder();

export type WebhookProvider = 'polar' | 'stripe' | 'github';

export interface VerifyWebhookInput {
  rawBody: string;
  headers: Headers;
  secret: string;
  provider?: WebhookProvider;
  toleranceSeconds?: number;
  nowMs?: number;
}

export interface VerifyWebhookResult {
  ok: boolean;
  provider: WebhookProvider | 'unknown';
  detail: string;
}

function timingSafeEqual(a: string, b: string): boolean {
  const ab = encoder.encode(a);
  const bb = encoder.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacSha256(keyBytes: Uint8Array, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(message)));
}

export async function signStandardWebhook(
  webhookId: string,
  timestampSeconds: number,
  rawBody: string,
  secret: string
): Promise<string> {
  const keyBytes = secret.startsWith('whsec_') ? base64ToBytes(secret.slice(6)) : encoder.encode(secret);
  const sig = await hmacSha256(keyBytes, `${webhookId}.${timestampSeconds}.${rawBody}`);
  return `v1,${bytesToBase64(sig)}`;
}

export async function signStripeWebhook(
  timestampSeconds: number,
  rawBody: string,
  secret: string
): Promise<string> {
  const sig = await hmacSha256(encoder.encode(secret), `${timestampSeconds}.${rawBody}`);
  return `t=${timestampSeconds},v1=${bytesToHex(sig)}`;
}

export async function signGithubWebhook(rawBody: string, secret: string): Promise<string> {
  const sig = await hmacSha256(encoder.encode(secret), rawBody);
  return `sha256=${bytesToHex(sig)}`;
}

export async function verifyWebhook(input: VerifyWebhookInput): Promise<VerifyWebhookResult> {
  const tolerance = input.toleranceSeconds ?? 300;
  const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1000);
  const h = input.headers;

  const detected: WebhookProvider | 'unknown' =
    input.provider ??
    (h.get('webhook-signature')
      ? 'polar'
      : h.get('stripe-signature')
        ? 'stripe'
        : h.get('x-hub-signature-256')
          ? 'github'
          : 'unknown');

  if (detected === 'polar') {
    const id = h.get('webhook-id')?.trim();
    const ts = h.get('webhook-timestamp')?.trim();
    const sigHeader = h.get('webhook-signature')?.trim();
    if (!id || !ts || !sigHeader) {
      return { ok: false, provider: 'polar', detail: 'Missing Standard Webhooks headers' };
    }
    const tsNum = Number(ts);
    if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > tolerance) {
      return { ok: false, provider: 'polar', detail: 'Timestamp outside tolerance window' };
    }
    const expected = (await signStandardWebhook(id, tsNum, input.rawBody, input.secret)).slice(3);
    const matched = sigHeader.split(/\s+/).some((p) => {
      const [ver, val] = p.split(',');
      return ver === 'v1' && val && timingSafeEqual(val, expected);
    });
    return matched
      ? { ok: true, provider: 'polar', detail: 'Standard Webhooks HMAC verified' }
      : { ok: false, provider: 'polar', detail: 'Standard Webhooks signature mismatch' };
  }

  if (detected === 'stripe') {
    const header = h.get('stripe-signature')?.trim();
    if (!header) return { ok: false, provider: 'stripe', detail: 'Missing stripe-signature header' };
    const parts = header.split(',').map((p) => p.trim());
    const tVal = parts.find((p) => p.startsWith('t='))?.slice(2);
    const v1Vals = parts.filter((p) => p.startsWith('v1=')).map((p) => p.slice(3));
    const tsNum = Number(tVal);
    if (!tVal || !Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > tolerance) {
      return { ok: false, provider: 'stripe', detail: 'Stripe timestamp outside tolerance window' };
    }
    const expectedHex = bytesToHex(await hmacSha256(encoder.encode(input.secret), `${tVal}.${input.rawBody}`));
    const matched = v1Vals.some((v) => timingSafeEqual(v.toLowerCase(), expectedHex));
    return matched
      ? { ok: true, provider: 'stripe', detail: 'Stripe v1 signature verified' }
      : { ok: false, provider: 'stripe', detail: 'Stripe v1 signature mismatch' };
  }

  if (detected === 'github') {
    const header = h.get('x-hub-signature-256')?.trim();
    if (!header) return { ok: false, provider: 'github', detail: 'Missing x-hub-signature-256 header' };
    const expected = await signGithubWebhook(input.rawBody, input.secret);
    const matched = timingSafeEqual(header.toLowerCase(), expected.toLowerCase());
    return matched
      ? { ok: true, provider: 'github', detail: 'GitHub sha256 signature verified' }
      : { ok: false, provider: 'github', detail: 'GitHub sha256 signature mismatch' };
  }

  return { ok: false, provider: 'unknown', detail: 'No recognized webhook signature header found' };
}
