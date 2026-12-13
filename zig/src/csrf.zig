//! Argus CSRF — Zig skeleton. signNonce = base64url(HMAC-SHA256).
const std = @import("std");
pub fn signNonce(alloc: std.mem.Allocator, secret: []const u8, nonce: []const u8) ![]u8 {
    var mac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    mac.update(nonce);
    var digest: [32]u8 = undefined;
    mac.final(&digest);
    const out = try alloc.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(32));
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, &digest);
    return out;
}
test "api" { const a = std.testing.allocator; const s = try signNonce(a, "k", "n"); defer a.free(s); try std.testing.expect(s.len > 0); }
