import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signGithubWebhook,
  signStandardWebhook,
  signStripeWebhook,
  verifyWebhook
} from '../dist/index.js';

test('auto-detects and verifies Polar, Stripe, and GitHub signatures while rejecting tampering/replay', async () => {
  const nowMs = 1_797_200_000_000;
  const ts = Math.floor(nowMs / 1000);
  const body = '{"event":"ok"}';

  const pSecret = 'whsec_' + btoa('polar-secret-123');
  const pSig = await signStandardWebhook('id_1', ts, body, pSecret);
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body,
        headers: new Headers({ 'webhook-id': 'id_1', 'webhook-timestamp': String(ts), 'webhook-signature': pSig }),
        secret: pSecret,
        nowMs
      })
    ).ok,
    true
  );
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body,
        headers: new Headers({ 'webhook-id': 'id_1', 'webhook-timestamp': String(ts - 900), 'webhook-signature': pSig }),
        secret: pSecret,
        nowMs
      })
    ).ok,
    false
  );

  const sSecret = 'whsec_stripe_secret';
  const sSig = await signStripeWebhook(ts, body, sSecret);
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body,
        headers: new Headers({ 'stripe-signature': sSig }),
        secret: sSecret,
        nowMs
      })
    ).ok,
    true
  );
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body + 'x',
        headers: new Headers({ 'stripe-signature': sSig }),
        secret: sSecret,
        nowMs
      })
    ).ok,
    false
  );

  const gSecret = 'gh_secret';
  const gSig = await signGithubWebhook(body, gSecret);
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body,
        headers: new Headers({ 'x-hub-signature-256': gSig }),
        secret: gSecret,
        nowMs
      })
    ).ok,
    true
  );
  assert.equal(
    (
      await verifyWebhook({
        rawBody: body,
        headers: new Headers({ 'x-hub-signature-256': 'sha256=deadbeef' }),
        secret: gSecret,
        nowMs
      })
    ).ok,
    false
  );
});
