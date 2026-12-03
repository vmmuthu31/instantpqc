#include "instant_pqc.hpp"
#include <cassert>
#include <iostream>

int main() {
    const std::string sample =
        "EVP_PKEY* key = nullptr;\n"
        "RSA* r = RSA_new();\n"
        "const EVP_CIPHER* c = EVP_aes_128_gcm();\n";

    auto hits = instant_pqc::scan_cpp_source(sample);
    assert(hits.size() == 2);

    instant_pqc::PqcStandards stds;
    std::cout << "[Instant PQC C++] Passed! Default KEM: " << stds.kem << "\n";
    return 0;
}
