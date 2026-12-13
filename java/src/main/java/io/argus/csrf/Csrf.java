package io.argus.csrf;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
/** Argus CSRF (Java) — skeleton mirroring node signNonce/verify. */
public final class Csrf {
    public static String signNonce(String secret, String nonce) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(nonce.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { throw new RuntimeException(e); }
    }
    public static boolean verify(String cookie, String submitted, String secret) {
        if (cookie == null || submitted == null || cookie.isEmpty() || submitted.isEmpty()) return false;
        int dot = cookie.indexOf('.');
        if (dot <= 0 || dot == cookie.length() - 1) return false;
        String nonce = cookie.substring(0, dot);
        String sig = cookie.substring(dot + 1);
        byte[] a = sig.getBytes(StandardCharsets.UTF_8);
        byte[] b = signNonce(secret, nonce).getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(a, b)) return false;
        return MessageDigest.isEqual(cookie.getBytes(StandardCharsets.UTF_8), submitted.getBytes(StandardCharsets.UTF_8));
    }
}
