# frozen_string_literal: true
require "openssl"
module ArgusCsrf
  module_function

  def b64url(bytes)
    [bytes].pack("m0").tr("+/", "-_").delete("=")
  end

  def sign_nonce(secret, nonce)
    b64url(OpenSSL::HMAC.digest("SHA256", secret, nonce))
  end

  def secure_eq(a, b)
    return false unless a.is_a?(String) && b.is_a?(String) && a.bytesize == b.bytesize
    OpenSSL.fixed_length_secure_compare(a, b)
  rescue StandardError
    false
  end

  def verify(cookie, submitted, secret)
    return false if cookie.nil? || submitted.nil? || cookie.empty? || submitted.empty?
    dot = cookie.index(".")
    return false if dot.nil? || dot.zero? || dot == cookie.length - 1
    nonce = cookie[0...dot]
    sig = cookie[(dot + 1)..]
    return false unless secure_eq(sig, sign_nonce(secret, nonce))
    secure_eq(cookie, submitted)
  end
end
