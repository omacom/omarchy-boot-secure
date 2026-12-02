package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
)

const (
	// PinnedCASHA256 is the SHA-256 fingerprint of the Omarchy Secure Boot Root CA DER certificate.
	PinnedCASHA256 = "b9b3aef73dd1b80336f2ecd768a96d7697decbc1e22e23c6f9311c069c997307"

	defaultCADER = "/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.der"
	defaultCAPEM = "/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.pem"
)

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (c *Config) expectedCASHA256() (string, error) {
	if c.ExpectedCASHA256 == "" {
		return PinnedCASHA256, nil
	}
	if !isValidSHA256Hex(c.ExpectedCASHA256) {
		return "", fmt.Errorf("invalid expected CA SHA-256 %q (must be 64 lowercase hex characters)", c.ExpectedCASHA256)
	}
	return c.ExpectedCASHA256, nil
}

// verifyCA validates that CA_DER and CA_PEM exist, contain no private key,
// parse as the same X.509 certificate, and match the pinned SHA-256 fingerprint.
func verifyCA(c *Config) ([]byte, string, error) {
	expected, err := c.expectedCASHA256()
	if err != nil {
		return nil, "", err
	}

	derBytes, err := os.ReadFile(c.CADER)
	if err != nil {
		return nil, "", fmt.Errorf("read Root CA DER (%s): %w", c.CADER, err)
	}
	if len(derBytes) == 0 {
		return nil, "", fmt.Errorf("root CA DER is empty (%s)", c.CADER)
	}

	pemBytes, err := os.ReadFile(c.CAPEM)
	if err != nil {
		return nil, "", fmt.Errorf("read Root CA PEM (%s): %w", c.CAPEM, err)
	}
	if bytes.Contains(pemBytes, []byte("PRIVATE KEY")) {
		return nil, "", fmt.Errorf("root CA PEM contains a private key (%s)", c.CAPEM)
	}

	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", fmt.Errorf("root CA PEM is not a valid CERTIFICATE block (%s)", c.CAPEM)
	}
	if extra, _ := pem.Decode(rest); extra != nil {
		return nil, "", fmt.Errorf("root CA PEM contains unexpected extra PEM blocks (%s)", c.CAPEM)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, "", fmt.Errorf("parse Root CA certificate (%s): %w", c.CAPEM, err)
	}

	derSum := sha256.Sum256(derBytes)
	derHex := hex.EncodeToString(derSum[:])
	if derHex != expected {
		return nil, "", fmt.Errorf("root CA DER SHA-256 mismatch: got %s, want %s", derHex, expected)
	}

	pemSum := sha256.Sum256(block.Bytes)
	pemHex := hex.EncodeToString(pemSum[:])
	if pemHex != expected {
		return nil, "", fmt.Errorf("root CA PEM SHA-256 mismatch: got %s, want %s", pemHex, expected)
	}

	return derBytes, derHex, nil
}
