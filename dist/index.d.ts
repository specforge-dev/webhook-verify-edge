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
export declare function signStandardWebhook(webhookId: string, timestampSeconds: number, rawBody: string, secret: string): Promise<string>;
export declare function signStripeWebhook(timestampSeconds: number, rawBody: string, secret: string): Promise<string>;
export declare function signGithubWebhook(rawBody: string, secret: string): Promise<string>;
export declare function verifyWebhook(input: VerifyWebhookInput): Promise<VerifyWebhookResult>;
