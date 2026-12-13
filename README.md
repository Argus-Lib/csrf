# csrf — cross-site request forgery protection

> Part of the [Argus](https://github.com/Argus-Lib) security family.

Two modes, one HMAC primitive, every language passes the same
[`spec/vectors`](spec/vectors):

- **signed double-submit** (stateless): server signs a nonce; the cookie token and
  the form/header token must match and be well-signed.
- **synchronizer token** (stateful): per-session token stored in a **pluggable
  store** (memory default, Redis/custom).

## Layout

```
csrf/
├── spec/vectors/        # signNonce(secret,nonce) → sig (cross-language)
├── node/                # TS reference (double-submit + synchronizer over @argus/store)
├── python/  go/  rust/  php/  ruby/  cpp/   # ports, all match signatures
├── java/  zig/          # skeletons
```

## Node quick start

```ts
import { buildCsrf } from "@argus/csrf";

const csrf = await buildCsrf({ secret: process.env.CSRF_SECRET, mode: "double-submit" });
const token = await csrf.issue();               // set as cookie + embed in form
// on POST:
if (!(await csrf.verify(req.cookies._csrf, req.body._csrf))) throw new Error("bad csrf");
```

Stateful mode: `buildCsrf({ mode: "synchronizer", secret, redisUrl })` — storage is
configurable per `@argus/store`.

## Why signed double-submit

An attacker on a sibling domain can *set* a cookie, but they cannot **sign** it
without the server secret. So signing the cookie-token defeats the classic
"plant a cookie, mirror it back" attack while staying stateless.

## Conformance

```bash
make conformance   # every installed port reproduces spec/vectors/csrf-v1.json signatures
```

Verified ports: **Node · Python · Go · Rust · PHP · Ruby · C++**.

## What it does NOT do

- **Does not replace `SameSite` cookies** — use `SameSite=Lax/Strict` as the first line; CSRF tokens are the second.
- Double-submit requires the cookie be `HttpOnly`-safe but readable by JS for the token copy (or use a dedicated non-HttpOnly CSRF cookie).
- Synchronizer mode needs session identity + a shared store for multi-instance.

## License

Apache-2.0.
