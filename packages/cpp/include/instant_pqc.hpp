#pragma once

#include <string>
#include <vector>
#include <sstream>

namespace instant_pqc {

struct PqcStandards {
    const char* kem = "X25519+ML-KEM-768";
    const char* signature = "Ed25519+ML-DSA-65";
    const char* symmetric = "AES-256-GCM";
    const char* hash = "SHA3-256";
};

inline std::vector<std::string> scan_cpp_source(const std::string& source) {
    static const std::vector<std::string> patterns = {
        "RSA_generate_key",
        "RSA_new",
        "EC_KEY_new",
        "DH_new",
        "EVP_PKEY_RSA",
        "EVP_PKEY_EC",
        "EVP_aes_128_"
    };

    std::vector<std::string> findings;
    std::istringstream stream(source);
    std::string line;
    size_t line_num = 0;

    while (std::getline(stream, line)) {
        ++line_num;
        if (line.find("[Instant-PQC]") != std::string::npos) continue;
        for (const auto& pat : patterns) {
            if (line.find(pat) != std::string::npos) {
                findings.push_back("Line " + std::to_string(line_num) + ": " + line);
                break;
            }
        }
    }
    return findings;
}

} // namespace instant_pqc
