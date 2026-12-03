package instantpqc

import (
	"crypto/tls"
	"testing"
)

func TestNewHybridTLSConfig(t *testing.T) {
	cfg := NewHybridTLSConfig(nil)
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum version, got %d", cfg.MinVersion)
	}
	if len(cfg.CurvePreferences) == 0 {
		t.Fatal("expected non-empty CurvePreferences")
	}
}

func TestScanLines(t *testing.T) {
	sample := `package main
import (
	"crypto/rsa"
	"crypto/sha256"
)`
	findings := ScanLines(sample)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
}
