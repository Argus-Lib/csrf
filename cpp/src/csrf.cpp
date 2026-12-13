#include "csrf.hpp"
#include <openssl/hmac.h>
#include <openssl/crypto.h>
namespace argus {
static std::string b64url(const unsigned char* d, size_t n) {
    std::string out; out.resize(4 * ((n + 2) / 3) + 1);
    int len = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), d, static_cast<int>(n));
    out.resize(len);
    for (auto& c : out) { if (c == '+') c = '-'; else if (c == '/') c = '_'; }
    while (!out.empty() && out.back() == '=') out.pop_back();
    return out;
}
std::string sign_nonce(const std::string& secret, const std::string& nonce) {
    unsigned char out[EVP_MAX_MD_SIZE]; unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), (int)secret.size(), reinterpret_cast<const unsigned char*>(nonce.data()), nonce.size(), out, &len);
    return b64url(out, len);
}
bool verify(const std::optional<std::string>& cookie, const std::optional<std::string>& submitted, const std::string& secret) {
    if (!cookie || !submitted || cookie->empty() || submitted->empty()) return false;
    auto dot = cookie->find('.');
    if (dot == std::string::npos || dot == 0 || dot == cookie->size() - 1) return false;
    std::string nonce = cookie->substr(0, dot);
    std::string sig = cookie->substr(dot + 1);
    std::string expected = sign_nonce(secret, nonce);
    if (sig.size() != expected.size() || CRYPTO_memcmp(sig.data(), expected.data(), sig.size()) != 0) return false;
    return cookie->size() == submitted->size() && CRYPTO_memcmp(cookie->data(), submitted->data(), cookie->size()) == 0;
}
}
