import { describe, expect, it } from "vitest";
import { DoubleSubmitCsrf, SynchronizerCsrf, signNonce, constantTimeEqual } from "../src/csrf.js";
import { buildCsrf } from "../src/build.js";
import { MemoryStore } from "@argus-lib/store";

const SECRET = "csrf-test-secret";

describe("double-submit", () => {
  const ds = new DoubleSubmitCsrf({ secret: SECRET });

  it("verifies a matching issued token", () => {
    const t = ds.issue();
    expect(ds.verify(t, t)).toBe(true);
  });
  it("rejects mismatched tokens", () => {
    const a = ds.issue();
    const b = ds.issue();
    expect(ds.verify(a, b)).toBe(false);
  });
  it("rejects a forged (unsigned / wrong-secret) token", () => {
    const forged = "attacker-nonce.deadbeef";
    expect(ds.verify(forged, forged)).toBe(false);
  });
  it("rejects missing tokens", () => {
    expect(ds.verify(undefined, "x")).toBe(false);
    expect(ds.verify("x", undefined)).toBe(false);
  });
});

describe("synchronizer", () => {
  it("verifies stored session token", async () => {
    const s = new SynchronizerCsrf(SECRET, new MemoryStore());
    const t = await s.issue("sess1");
    expect(await s.verify("sess1", t)).toBe(true);
    expect(await s.verify("sess2", t)).toBe(false); // wrong session
  });
});

describe("signNonce / constantTimeEqual", () => {
  it("HMAC is deterministic and verifiable by another impl", () => {
    expect(signNonce(SECRET, "abc")).toBe(signNonce(SECRET, "abc"));
    expect(signNonce(SECRET, "abc")).not.toBe(signNonce("other", "abc"));
  });
  it("constant-time equal", () => {
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("abc", "abd")).toBe(false);
    expect(constantTimeEqual("abc", "abcd")).toBe(false);
  });
});

describe("buildCsrf", () => {
  it("double-submit mode is stateless", async () => {
    const csrf = await buildCsrf({ secret: SECRET, mode: "double-submit" });
    const t = await csrf.issue();
    expect(await csrf.verify(t as string, t as string)).toBe(true);
  });
  it("synchronizer mode uses injected store", async () => {
    const store = new MemoryStore();
    const csrf = await buildCsrf({ secret: SECRET, mode: "synchronizer", store });
    const t = await csrf.issue("s");
    expect(await csrf.verify("s", t as string)).toBe(true);
  });
});
