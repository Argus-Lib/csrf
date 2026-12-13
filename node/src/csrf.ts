import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { KeyValueStore } from "@argus-lib/store";

const b64url = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");

/** HMAC-SHA256(secret, nonce) → base64url. The public cross-language primitive. */
export function signNonce(secret: string, nonce: string): string {
  return b64url(createHmac("sha256", secret).update(nonce).digest());
}

export function randomNonce(): string {
  return b64url(randomBytes(18)); // 144 bits
}

export interface DoubleSubmitOptions {
  /** Signing secret (HS256). Keep server-side. */
  secret: string;
  /** Token form: "<nonce>.<sig>". */
  tokenLength?: number;
}

/**
 * **Signed double-submit cookie** — stateless CSRF protection.
 *
 * 1. Server issues a token = `<nonce>.<sig>` and sets it in a cookie.
 * 2. The page also embeds the same token (form field or `X-CSRF-Token` header).
 * 3. On a state-changing request, the server checks: cookie token is well-signed,
 *    AND equals the submitted token (constant-time).
 *
 * The HMAC stops an attacker from forging a token even if they can set cookies
 * (which they can, for their own domain) — only the server can sign a nonce.
 */
export class DoubleSubmitCsrf {
  constructor(private opts: DoubleSubmitOptions) {}

  issue(): string {
    const nonce = randomNonce();
    return `${nonce}.${signNonce(this.opts.secret, nonce)}`;
  }

  /** Verify the submitted token matches the cookie token and is well-signed. */
  verify(cookieToken: string | undefined, submittedToken: string | undefined): boolean {
    if (!cookieToken || !submittedToken) return false;
    if (!this.wellSigned(cookieToken)) return false;
    return constantTimeEqual(cookieToken, submittedToken);
  }

  private wellSigned(token: string): boolean {
    const dot = token.indexOf(".");
    if (dot <= 0 || dot === token.length - 1) return false;
    const nonce = token.slice(0, dot);
    const sig = token.slice(dot + 1);
    const expected = signNonce(this.opts.secret, nonce);
    return constantTimeEqual(sig, expected);
  }
}

/**
 * **Synchronizer token** — stateful CSRF protection.
 *
 * The server generates a random token per session and stores it in a pluggable
 * `KeyValueStore` (memory default, Redis/custom via config). Verification is a
 * constant-time compare against the stored value.
 */
export class SynchronizerCsrf {
  constructor(
    private secret: string,
    private store: KeyValueStore,
    private ttlSec = 3600,
  ) {}

  async issue(sessionId: string): Promise<string> {
    const nonce = randomNonce();
    const token = `${nonce}.${signNonce(this.secret, nonce)}`;
    await this.store.set(`csrf:${sessionId}`, token, this.ttlSec);
    return token;
  }

  async verify(sessionId: string, submittedToken: string | undefined): Promise<boolean> {
    if (!submittedToken) return false;
    const stored = await this.store.get(`csrf:${sessionId}`);
    if (!stored) return false;
    return constantTimeEqual(stored, submittedToken);
  }
}

/** Constant-time string compare (UTF-8). */
export function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}
