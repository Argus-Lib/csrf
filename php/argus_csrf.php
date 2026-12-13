<?php
declare(strict_types=1);
namespace ArgusCsrf;
final class Csrf {
    public static function signNonce(string $secret, string $nonce): string {
        return rtrim(strtr(base64_encode(hash_hmac('sha256', $nonce, $secret, true)), '+/', '-_'), '=');
    }
    public static function verify(?string $cookie, ?string $submitted, string $secret): bool {
        if ($cookie === null || $submitted === null || $cookie === '' || $submitted === '') return false;
        $dot = strpos($cookie, '.');
        if ($dot === false || $dot === 0 || $dot === strlen($cookie) - 1) return false;
        $nonce = substr($cookie, 0, $dot);
        $sig = substr($cookie, $dot + 1);
        if (!hash_equals(self::signNonce($secret, $nonce), $sig)) return false;
        return hash_equals($cookie, $submitted);
    }
}
