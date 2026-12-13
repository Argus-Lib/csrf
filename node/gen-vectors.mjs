import { signNonce } from "./dist/index.js";
import { writeFileSync } from "node:fs";
// Cross-language vectors: for a fixed secret+nonce, the expected signature must
// match in every language (HMAC-SHA256, base64url-no-pad).
const secret = "csrf-test-secret-0123456789";
const nonces = ["abc", "nonce-1", "AAAAAAAAAAAAAAAAAAAAAAAA", "x.y_z-9"];
const cases = nonces.map((nonce) => ({ secret, nonce, sig: signNonce(secret, nonce) }));
// Also a few double-submit decision vectors.
const decisions = [
  { name: "match", cookie: "n.SIG", submitted: "n.SIG", expect: true, signed: true },
  { name: "mismatch", cookie: "n1.SIG1", submitted: "n2.SIG2", expect: false, signed: true },
];
writeFileSync("../spec/vectors/csrf-v1.json", JSON.stringify({
  $comment: "signNonce = base64url-no-pad( HMAC-SHA256(secret, nonce) ). Every language must reproduce sig for each nonce.",
  signatures: cases,
  decisions,
}, null, 2) + "\n");
console.log("csrf vectors:", cases.length, "signatures");
for (const c of cases) console.log(" ", c.nonce, "->", c.sig);
