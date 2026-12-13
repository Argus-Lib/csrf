import { createStore, type KeyValueStore, type StoreFactoryOptions } from "@argus-lib/store";
import { DoubleSubmitCsrf, SynchronizerCsrf, type DoubleSubmitOptions } from "./csrf.js";

export * from "./csrf.js";
export { createStore, type KeyValueStore, type StoreFactoryOptions };

export type CsrfMode = "double-submit" | "synchronizer";

export interface BuildCsrfOptions extends StoreFactoryOptions {
  mode?: CsrfMode;
  secret: string;
  ttlSec?: number;
  /** Explicit store wins over backend selection. */
  store?: KeyValueStore;
}

export interface Csrf {
  mode: CsrfMode;
  /** Issue a token (double-submit: no session needed; sync: per session). */
  issue(sessionId?: string): Promise<string> | string;
  /** Verify cookie+submitted (double-submit) or session+submitted (synchronizer). */
  verify(a: string | undefined, b: string | undefined): Promise<boolean> | boolean;
}

/**
 * Build a CSRF protector with **configurable storage** and a selectable mode.
 *
 *   buildCsrf({ mode: "double-submit", secret })          // stateless
 *   buildCsrf({ mode: "synchronizer", secret, redisUrl })  // stateful, distributed
 */
export async function buildCsrf(options: BuildCsrfOptions): Promise<Csrf> {
  const mode = options.mode ?? "double-submit";

  if (mode === "double-submit") {
    const ds = new DoubleSubmitCsrf({ secret: options.secret } as DoubleSubmitOptions);
    return {
      mode,
      issue: () => ds.issue(),
      verify: (cookie, submitted) => ds.verify(cookie, submitted),
    };
  }

  const { store } = await createStore(options);
  const sync = new SynchronizerCsrf(options.secret, store, options.ttlSec ?? 3600);
  return {
    mode,
    issue: (sessionId = "default") => sync.issue(sessionId),
    verify: (sessionId, submitted) => sync.verify(sessionId ?? "default", submitted),
  };
}
