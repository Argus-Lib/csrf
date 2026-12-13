#pragma once
#include <optional>
#include <string>
namespace argus {
std::string sign_nonce(const std::string& secret, const std::string& nonce);
bool verify(const std::optional<std::string>& cookie, const std::optional<std::string>& submitted, const std::string& secret);
}
