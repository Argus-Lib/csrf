#include "csrf.hpp"
#include <fstream>
#include <iostream>
#include <string>
// The vectors have one object per few lines: "secret": "...", "nonce": "...", "sig": "..."
static std::string field(const std::string& line, const std::string& key) {
    auto kp = line.find("\"" + key + "\":");
    if (kp == std::string::npos) return "";
    auto q1 = line.find('"', kp + key.size() + 3);
    if (q1 == std::string::npos) return "";
    auto q2 = line.find('"', q1 + 1);
    if (q2 == std::string::npos) return "";
    return line.substr(q1 + 1, q2 - q1 - 1);
}
int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::ifstream f(argv[1]);
    std::string line, secret, nonce, sig;
    int fails = 0, n = 0;
    while (std::getline(f, line)) {
        std::string s = field(line, "secret");
        std::string no = field(line, "nonce");
        std::string sg = field(line, "sig");
        if (!s.empty()) secret = s;
        if (!no.empty()) nonce = no;
        if (!sg.empty()) {
            n++;
            if (argus::sign_nonce(secret, nonce) != sg) { std::cout << "  FAIL " << nonce << "\n"; fails++; }
        }
    }
    std::cout << (fails == 0 ? "CSRF (cpp): all signatures matched" : "CSRF (cpp): failures") << " [" << n << "]\n";
    return fails == 0 ? 0 : 1;
}
