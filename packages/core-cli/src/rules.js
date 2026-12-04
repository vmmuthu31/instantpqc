export const PQC_ALGORITHMS = {
  kem: {
    hybrid: {
      name: 'X25519+ML-KEM-768',
      tlsGroup: 'X25519MLKEM768',
      fips: 'FIPS 203 (Hybrid)',
      securityLevel: 'NIST Level 3 + Classical X25519'
    },
    strict: {
      name: 'ML-KEM-768',
      tlsGroup: 'MLKEM768',
      fips: 'FIPS 203',
      securityLevel: 'NIST Level 3 (192-bit equivalent)'
    },
    cnsa2: {
      name: 'ML-KEM-1024',
      tlsGroup: 'MLKEM1024',
      fips: 'FIPS 203 / NSA CNSA 2.0',
      securityLevel: 'NIST Level 5 (CNSA 2.0)'
    }
  },
  signature: {
    hybrid: {
      name: 'Ed25519+ML-DSA-65',
      fips: 'FIPS 204 (Hybrid)',
      securityLevel: 'NIST Level 3 + Classical Ed25519'
    },
    strict: {
      name: 'ML-DSA-65',
      fips: 'FIPS 204',
      securityLevel: 'NIST Level 3'
    },
    cnsa2: {
      name: 'ML-DSA-87',
      firmware: 'LMS / XMSS (NIST SP 800-208)',
      fips: 'FIPS 204 / NSA CNSA 2.0',
      securityLevel: 'NIST Level 5 (CNSA 2.0)'
    },
    stateless: {
      name: 'SLH-DSA-SHA2-128s',
      fips: 'FIPS 205',
      securityLevel: 'NIST Level 1 (Stateless Hash-Based)'
    }
  },
  symmetric: {
    cipher: 'AES-256-GCM',
    hash: 'SHA3-256',
    cnsa2Hash: 'SHA-384 / SHA-512'
  }
};

export const LANGUAGE_EXTENSIONS = {
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.py': 'python',
  '.go': 'go',
  '.rs': 'rust',
  '.java': 'java',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.cxx': 'cpp',
  '.h': 'cpp',
  '.hpp': 'cpp',
  '.pem': 'pki',
  '.crt': 'pki',
  '.key': 'pki',
  '.conf': 'iac',
  '.tf': 'iac',
  '.yaml': 'iac',
  '.yml': 'iac',
  '.cs': 'csharp',
  '.php': 'php',
  '.rb': 'ruby',
  '.kt': 'kotlin',
  '.swift': 'swift'
};

export const LOCKFILE_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'poetry.lock',
  'go.sum',
  'Cargo.lock'
]);

export const SHADOW_CRYPTO_PACKAGES = [
  { name: 'node-rsa', algorithm: 'RSA', recommendedPqc: '@noble/post-quantum (ML-KEM-768)' },
  { name: 'jsonwebtoken', algorithm: 'RSA/ECDSA JWT', recommendedPqc: 'ML-DSA-65 Hybrid JWT' },
  { name: 'pycryptodome', algorithm: 'Classical RSA/ECC', recommendedPqc: 'pqcrypto (ML-KEM-768)' },
  { name: 'rsa', algorithm: 'RSA', recommendedPqc: 'pqcrypto / ML-KEM-768' },
  { name: 'ecdsa', algorithm: 'ECDSA', recommendedPqc: 'ML-DSA-65' }
];

export const MANIFEST_FILES = {
  'package.json': 'javascript',
  'requirements.txt': 'python',
  'pyproject.toml': 'python',
  'go.mod': 'go',
  'Cargo.toml': 'rust',
  'pom.xml': 'java',
  'build.gradle': 'java',
  'CMakeLists.txt': 'cpp'
};

export const DETECTION_RULES = [
  // JavaScript / TypeScript
  {
    id: 'js-rsa-keygen',
    languages: ['javascript', 'typescript'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]/g,
    currentAlgorithm: 'RSA',
    recommendedPqc: 'ML-KEM-768 / ML-DSA-65',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'RSA key generation is vulnerable to Shor’s algorithm on quantum computers.'
  },
  {
    id: 'js-ec-keygen',
    languages: ['javascript', 'typescript'],
    category: 'signature',
    severity: 'CRITICAL',
    pattern: /generateKeyPair(?:Sync)?\s*\(\s*['"](?:ec|dsa|ed25519|x25519)['"]/g,
    currentAlgorithm: 'ECDSA / Ed25519 / X25519',
    recommendedPqc: 'Ed25519+ML-DSA-65 / X25519+ML-KEM-768',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Elliptic-curve cryptography is broken by Shor’s algorithm.'
  },
  {
    id: 'js-dh-ecdh',
    languages: ['javascript', 'typescript'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /create(?:DiffieHellman|ECDH)\s*\(/g,
    currentAlgorithm: 'DH / ECDH',
    recommendedPqc: 'X25519+ML-KEM-768',
    fipsStandard: 'FIPS 203',
    description: 'Classical Diffie-Hellman key exchange is vulnerable to Harvest-Now-Decrypt-Later.'
  },
  {
    id: 'js-tls-server',
    languages: ['javascript', 'typescript'],
    category: 'tls',
    severity: 'HIGH',
    pattern: /(?:https|tls)\.createServer\s*\(/g,
    currentAlgorithm: 'Classical TLS Key Exchange',
    recommendedPqc: 'TLS 1.3 + X25519MLKEM768',
    fipsStandard: 'FIPS 203',
    description: 'TLS server should enforce TLS 1.3 and hybrid PQC key exchange curves.'
  },
  {
    id: 'js-jwt-classical',
    languages: ['javascript', 'typescript'],
    category: 'signature',
    severity: 'HIGH',
    pattern: /algorithm\s*:\s*['"](?:RS256|RS384|RS512|ES256|ES384|ES512)['"]/g,
    currentAlgorithm: 'RSA/ECDSA JWT Signing',
    recommendedPqc: 'ML-DSA-65',
    fipsStandard: 'FIPS 204',
    description: 'JWT asymmetric signing uses quantum-vulnerable RSA/ECDSA.'
  },
  {
    id: 'js-aes-128',
    languages: ['javascript', 'typescript'],
    category: 'symmetric',
    severity: 'MEDIUM',
    pattern: /['"]aes-128-(?:gcm|cbc|ctr)['"]/g,
    currentAlgorithm: 'AES-128',
    recommendedPqc: 'AES-256-GCM',
    fipsStandard: 'Grover Mitigation',
    description: 'AES-128 effective security drops to 64-bit under Grover’s algorithm; upgrade to AES-256.'
  },
  {
    id: 'js-weak-hash',
    languages: ['javascript', 'typescript'],
    category: 'hash',
    severity: 'MEDIUM',
    pattern: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/g,
    currentAlgorithm: 'MD5 / SHA-1',
    recommendedPqc: 'SHA3-256 / SHA-256',
    fipsStandard: 'FIPS 202',
    description: 'Legacy hash functions are cryptographically broken and weak against collision attacks.'
  },

  // Python
  {
    id: 'py-rsa-ec-keygen',
    languages: ['python'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /(?:rsa|ec|dsa|dh|x25519|ed25519)\.(?:generate_private_key|generate_parameters|X25519PrivateKey|Ed25519PrivateKey)/g,
    currentAlgorithm: 'RSA / ECC / DH',
    recommendedPqc: 'X25519+ML-KEM-768 / ML-DSA-65',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Classical asymmetric cryptography in Python is vulnerable to quantum attacks.'
  },
  {
    id: 'py-ssl-context',
    languages: ['python'],
    category: 'tls',
    severity: 'HIGH',
    pattern: /ssl\.(?:create_default_context|SSLContext)\s*\(/g,
    currentAlgorithm: 'Classical SSLContext',
    recommendedPqc: 'TLS 1.3 + PQC Hybrid Context',
    fipsStandard: 'FIPS 203',
    description: 'Python SSLContext should enforce TLS 1.3 and PQC-capable cipher/group policy.'
  },
  {
    id: 'py-weak-hash',
    languages: ['python'],
    category: 'hash',
    severity: 'MEDIUM',
    pattern: /hashlib\.(?:md5|sha1)\s*\(/g,
    currentAlgorithm: 'MD5 / SHA-1',
    recommendedPqc: 'hashlib.sha3_256',
    fipsStandard: 'FIPS 202',
    description: 'Weak hash algorithm detected; upgrade to SHA3-256.'
  },

  // Go
  {
    id: 'go-classical-imports',
    languages: ['go'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /"(?:crypto\/rsa|crypto\/ecdsa|crypto\/elliptic|crypto\/dsa)"/g,
    currentAlgorithm: 'Go RSA / ECDSA / DSA',
    recommendedPqc: 'ML-KEM-768 / ML-DSA-65 (circl / crypto/mlkem)',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Go standard classical asymmetric package is vulnerable to quantum attacks.'
  },
  {
    id: 'go-tls-config',
    languages: ['go'],
    category: 'tls',
    severity: 'HIGH',
    pattern: /&?tls\.Config\s*\{/g,
    currentAlgorithm: 'Go tls.Config',
    recommendedPqc: 'CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}',
    fipsStandard: 'FIPS 203',
    description: 'Go tls.Config should specify X25519MLKEM768 hybrid key exchange.'
  },
  {
    id: 'go-weak-hash',
    languages: ['go'],
    category: 'hash',
    severity: 'MEDIUM',
    pattern: /"(?:crypto\/md5|crypto\/sha1)"/g,
    currentAlgorithm: 'MD5 / SHA-1',
    recommendedPqc: 'crypto/sha256 / golang.org/x/crypto/sha3',
    fipsStandard: 'FIPS 202',
    description: 'Weak hash package imported in Go.'
  },

  // Rust
  {
    id: 'rust-classical-crypto',
    languages: ['rust'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /\b(?:RsaPrivateKey|RsaPublicKey|SigningKey|EphemeralSecret|p256::|k256::|x25519_dalek::|ed25519_dalek::)/g,
    currentAlgorithm: 'Rust RSA / ECC / X25519 / Ed25519',
    recommendedPqc: 'pqcrypto_mlkem / pqcrypto_mldsa',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Classical asymmetric primitives in Rust are vulnerable to Shor’s algorithm.'
  },
  {
    id: 'rust-aes128',
    languages: ['rust'],
    category: 'symmetric',
    severity: 'MEDIUM',
    pattern: /\bAes128\b/g,
    currentAlgorithm: 'Aes128',
    recommendedPqc: 'Aes256Gcm',
    fipsStandard: 'Grover Mitigation',
    description: 'Upgrade AES-128 to AES-256 for post-quantum symmetric security.'
  },

  // Java
  {
    id: 'java-keygen',
    languages: ['java'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /KeyPairGenerator\.getInstance\s*\(\s*"(?:RSA|EC|DSA|DiffieHellman|ECDH)"\s*\)/g,
    currentAlgorithm: 'Java JCA RSA/EC/DH',
    recommendedPqc: 'ML-KEM / ML-DSA (BouncyCastle PQC)',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Java KeyPairGenerator uses quantum-vulnerable classical algorithms.'
  },
  {
    id: 'java-signature',
    languages: ['java'],
    category: 'signature',
    severity: 'CRITICAL',
    pattern: /Signature\.getInstance\s*\(\s*"[^"]*(?:RSA|ECDSA|DSA)[^"]*"\s*\)/g,
    currentAlgorithm: 'Java RSA/ECDSA Signature',
    recommendedPqc: 'ML-DSA-65 (BouncyCastle)',
    fipsStandard: 'FIPS 204',
    description: 'Java Signature uses quantum-vulnerable classical signing.'
  },
  {
    id: 'java-weak-hash',
    languages: ['java'],
    category: 'hash',
    severity: 'MEDIUM',
    pattern: /MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)/g,
    currentAlgorithm: 'MD5 / SHA-1',
    recommendedPqc: 'SHA3-256',
    fipsStandard: 'FIPS 202',
    description: 'Legacy MessageDigest algorithm detected.'
  },

  // C++
  {
    id: 'cpp-openssl-classical',
    languages: ['cpp'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /\b(?:RSA_generate_key|RSA_new|EC_KEY_new|DH_new|EVP_PKEY_RSA|EVP_PKEY_EC|EVP_PKEY_X25519|EVP_PKEY_ED25519)\b/g,
    currentAlgorithm: 'OpenSSL RSA / EC / DH',
    recommendedPqc: 'liboqs (OQS_KEM_ml_kem_768 / OQS_SIG_ml_dsa_65)',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'C++ OpenSSL classical asymmetric call is vulnerable to quantum attacks.'
  },
  {
    id: 'cpp-aes128',
    languages: ['cpp'],
    category: 'symmetric',
    severity: 'MEDIUM',
    pattern: /\bEVP_aes_128_(?:gcm|cbc|ctr)\b/g,
    currentAlgorithm: 'EVP_aes_128_*',
    recommendedPqc: 'EVP_aes_256_gcm',
    fipsStandard: 'Grover Mitigation',
    description: 'Upgrade AES-128 to AES-256-GCM for post-quantum symmetric margin.'
  },

  // Firmware, Code-Signing & Hardware Root-of-Trust (NSA CNSA 2.0 Priority)
  {
    id: 'firmware-x509-signing',
    languages: ['javascript', 'typescript', 'python', 'go', 'rust', 'java', 'cpp'],
    category: 'firmware',
    severity: 'CRITICAL',
    pattern: /\b(?:PKCS7_sign|CMS_sign|x509\.CreateCertificate|X509Certificate2|verify_firmware|secure_boot|root_of_trust)\b/g,
    currentAlgorithm: 'Classical Firmware / X.509 Root-of-Trust',
    recommendedPqc: 'LMS / XMSS (SP 800-208) or ML-DSA-87 (CNSA 2.0)',
    fipsStandard: 'NSA CNSA 2.0 / FIPS 204',
    description: 'Firmware signatures and roots of trust are difficult to update post-deployment; prioritize CNSA 2.0 quantum-resistant signing immediately.'
  },

  // SAST: Hardcoded Private Keys & PKI Artifacts
  {
    id: 'sast-hardcoded-pem-key',
    languages: ['javascript', 'typescript', 'python', 'go', 'rust', 'java', 'cpp', 'pki', 'iac'],
    category: 'firmware',
    severity: 'CRITICAL',
    pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g,
    currentAlgorithm: 'Hardcoded Classical Private Key (PEM)',
    recommendedPqc: 'Externalize to KMS/HSM with ML-KEM / ML-DSA',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Hardcoded classical private key material detected in source or PKI file.'
  },

  // IaC & Proxy TLS Configurations (Nginx / Envoy / Terraform / K8s)
  {
    id: 'iac-legacy-tls',
    languages: ['iac'],
    category: 'tls',
    severity: 'HIGH',
    pattern: /(?:ssl_protocols\s+[^;]*(?:TLSv1(?:\.0|\.1|\.2)?)|min_protocol_version\s*:\s*TLSv1_[012]|tls_min_version\s*=\s*"1\.[012]")/g,
    currentAlgorithm: 'Legacy TLS (< 1.3) in IaC/Proxy',
    recommendedPqc: 'TLSv1.3 + X25519MLKEM768',
    fipsStandard: 'FIPS 203 / CNSA 2.0',
    description: 'Infrastructure config permits pre-TLS 1.3 protocols without PQC hybrid key exchange.'
  },

  // C# / .NET
  {
    id: 'csharp-classical-crypto',
    languages: ['csharp'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /\b(?:RSA\.Create|ECDsa\.Create|ECDiffieHellman\.Create|RSACryptoServiceProvider|DSACryptoServiceProvider)\b/g,
    currentAlgorithm: '.NET RSA / ECDsa / ECDH',
    recommendedPqc: 'ML-KEM-768 / ML-DSA-65 (.NET 9+ / BouncyCastle)',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: '.NET classical asymmetric primitive is vulnerable to quantum attacks.'
  },

  // PHP
  {
    id: 'php-classical-crypto',
    languages: ['php'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /\bopenssl_pkey_new\b|\bmd5\s*\(|\bsha1\s*\(/g,
    currentAlgorithm: 'PHP OpenSSL RSA/EC / MD5 / SHA-1',
    recommendedPqc: 'PQC Hybrid / SHA3-256',
    fipsStandard: 'FIPS 203 / FIPS 202',
    description: 'PHP classical OpenSSL keygen or weak hash detected.'
  },

  // Ruby
  {
    id: 'ruby-classical-crypto',
    languages: ['ruby'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /OpenSSL::PKey::(?:RSA|EC|DSA|DH)\b|Digest::(?:MD5|SHA1)\b/g,
    currentAlgorithm: 'Ruby OpenSSL RSA/EC / MD5 / SHA-1',
    recommendedPqc: 'PQC Hybrid / Digest::SHA256',
    fipsStandard: 'FIPS 203 / FIPS 202',
    description: 'Ruby classical OpenSSL key or weak digest detected.'
  },

  // Kotlin / Swift
  {
    id: 'mobile-classical-crypto',
    languages: ['kotlin', 'swift'],
    category: 'kem',
    severity: 'CRITICAL',
    pattern: /KeyPairGenerator\.getInstance\s*\(\s*"(?:RSA|EC)"|SecKeyCreateRandomKey|kSecAttrKeyType(?:RSA|EC)/g,
    currentAlgorithm: 'Mobile RSA / EC KeyPair',
    recommendedPqc: 'X25519+ML-KEM-768 / ML-DSA-65',
    fipsStandard: 'FIPS 203 / FIPS 204',
    description: 'Mobile classical asymmetric key generation is vulnerable to quantum attacks.'
  },

  // Dockerfile / Container OpenSSL Readiness
  {
    id: 'docker-legacy-openssl-base',
    languages: ['docker'],
    category: 'tls',
    severity: 'HIGH',
    pattern: /^FROM\s+(?:ubuntu:(?:18\.04|20\.04|22\.04|focal|jammy)|debian:(?:10|11|12|buster|bullseye|bookworm)|alpine:3\.(?:1[6-9]|20)|node:(?:16|18|20)|python:3\.(?:8|9|10|11|12))/i,
    currentAlgorithm: 'Container Base Image (OpenSSL < 3.5)',
    recommendedPqc: 'OpenSSL 3.5+ / ubuntu:24.04+ or oqs-provider',
    fipsStandard: 'FIPS 203 / CNSA 2.0',
    description: 'Base image ships OpenSSL < 3.5 without native ML-KEM/ML-DSA support; upgrade base image or build oqs-provider.'
  }
];
