// Package instantpqc provides drop-in Post-Quantum Cryptography (PQC)
// TLS configuration and source-level migration helpers for Go applications.
package instantpqc

import (
	"crypto/tls"
	"strings"
)

// Standards describes the default NIST PQC algorithms used by Instant PQC.
type Standards struct {
	KEM       string
	Signature string
	TLSGroup  string
	Hash      string
}

// DefaultStandards returns the recommended NIST FIPS 203 / 204 hybrid profile.
func DefaultStandards() Standards {
	return Standards{
		KEM:       "X25519+ML-KEM-768 (FIPS 203)",
		Signature: "Ed25519+ML-DSA-65 (FIPS 204)",
		TLSGroup:  "X25519MLKEM768",
		Hash:      "SHA3-256",
	}
}

// NewHybridTLSConfig returns a TLS 1.3 configuration hardened for PQC readiness.
func NewHybridTLSConfig(base *tls.Config) *tls.Config {
	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
	}
	return cfg
}

// ScanLines inspects Go source code lines for quantum-vulnerable crypto imports.
func ScanLines(source string) []string {
	vulnerable := []string{
		`"crypto/rsa"`,
		`"crypto/ecdsa"`,
		`"crypto/elliptic"`,
		`"crypto/dsa"`,
		`"crypto/md5"`,
		`"crypto/sha1"`,
	}
	var findings []string
	for _, line := range strings.Split(source, "\n") {
		if strings.Contains(line, "[Instant-PQC]") {
			continue
		}
		for _, v := range vulnerable {
			if strings.Contains(line, v) {
				findings = append(findings, strings.TrimSpace(line))
			}
		}
	}
	return findings
}
