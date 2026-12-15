package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testPCR7Authority struct {
	guid  [16]byte
	name  string
	owner [16]byte
	data  []byte
}

func buildTPM2EventLog(t *testing.T, authorities ...testPCR7Authority) []byte {
	t.Helper()
	var buf bytes.Buffer

	// 1. Initial TCG_PCClientPCREvent (Spec ID Event03) with SHA-1 (20) + SHA-256 (32).
	var spec bytes.Buffer
	spec.WriteString(tcgSpecIDEvent03Signature)
	_ = binary.Write(&spec, binary.LittleEndian, uint32(0)) // platformClass
	spec.Write([]byte{0, 2, 106, 2})                        // minor, major, errata, uintnSize
	_ = binary.Write(&spec, binary.LittleEndian, uint32(2)) // numberOfAlgorithms
	_ = binary.Write(&spec, binary.LittleEndian, uint16(4)) // SHA-1
	_ = binary.Write(&spec, binary.LittleEndian, uint16(20))
	_ = binary.Write(&spec, binary.LittleEndian, uint16(tpmAlgSHA256)) // SHA-256
	_ = binary.Write(&spec, binary.LittleEndian, uint16(sha256.Size))
	spec.WriteByte(0) // vendorInfoSize

	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // PCRIndex
	_ = binary.Write(&buf, binary.LittleEndian, uint32(evNoAction)) // EventType
	buf.Write(make([]byte, 20))                                     // SHA-1 zero digest
	_ = binary.Write(&buf, binary.LittleEndian, uint32(spec.Len())) // EventSize
	buf.Write(spec.Bytes())

	writeEvent2 := func(pcr, evType uint32, eventData []byte) {
		sum256 := sha256.Sum256(eventData)
		_ = binary.Write(&buf, binary.LittleEndian, pcr)
		_ = binary.Write(&buf, binary.LittleEndian, evType)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(2)) // Digests.Count
		_ = binary.Write(&buf, binary.LittleEndian, uint16(4))
		buf.Write(make([]byte, 20))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(tpmAlgSHA256))
		buf.Write(sum256[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eventData)))
		buf.Write(eventData)
	}

	// Standard PCR 7 SecureBoot config event + separator (present even on MSI FQ0001).
	writeEvent2(7, 0x80000001, []byte("SecureBootConfig"))
	writeEvent2(7, 0x00000004, []byte{0, 0, 0, 0})

	for _, auth := range authorities {
		var ev bytes.Buffer
		ev.Write(auth.guid[:])
		_ = binary.Write(&ev, binary.LittleEndian, uint64(len(auth.name)))
		varDataLen := uint64(len(auth.data))
		if len(auth.data) > 0 {
			varDataLen += 16
		}
		_ = binary.Write(&ev, binary.LittleEndian, varDataLen)
		for i := range len(auth.name) {
			ev.WriteByte(auth.name[i])
			ev.WriteByte(0)
		}
		if len(auth.data) > 0 {
			ev.Write(auth.owner[:])
			ev.Write(auth.data)
		}
		writeEvent2(7, evEFIVariableAuthority, ev.Bytes())
	}

	return buf.Bytes()
}

func buildDBAuthorityEventLog(t *testing.T, certs ...[]byte) []byte {
	t.Helper()
	auths := make([]testPCR7Authority, 0, len(certs))
	for _, cert := range certs {
		auths = append(auths, testPCR7Authority{
			guid: efiSecDBGUIDWire,
			name: "db",
			data: cert,
		})
	}
	return buildTPM2EventLog(t, auths...)
}

func TestParseTPM2PCR7DBAuthorities(t *testing.T) {
	caA := []byte{0x30, 0x82, 0x01, 0x0a, 0xaa}
	caB := []byte{0x30, 0x82, 0x01, 0x0b, 0xbb}

	t.Run("matches_db_authority_and_ignores_non_db", func(t *testing.T) {
		raw := buildTPM2EventLog(t,
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
			testPCR7Authority{guid: [16]byte{0x50, 0xab, 0x5d, 0x60}, name: "Shim", data: caB},
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "dbx", data: caB},
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caB},
		)
		certs, err := parseTPM2PCR7DBAuthorities(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 2 || !bytes.Equal(certs[0], caA) || !bytes.Equal(certs[1], caB) {
			t.Fatalf("unexpected certs: %x", certs)
		}
	})

	t.Run("zero_authorities_returns_empty", func(t *testing.T) {
		raw := buildTPM2EventLog(t)
		certs, err := parseTPM2PCR7DBAuthorities(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 0 {
			t.Fatalf("expected 0 certs, got %d", len(certs))
		}
	})

	t.Run("malformed_inputs_fail_closed", func(t *testing.T) {
		badSig := bytes.Clone(buildTPM2EventLog(t))
		badSig[32] ^= 0xff // flip Spec ID Event03 signature byte

		corruptDigest := bytes.Clone(buildDBAuthorityEventLog(t, caA))
		// Flip 1 byte in the last byte of the event payload so its SHA-256 digest no longer matches.
		corruptDigest[len(corruptDigest)-1] ^= 0x01

		badCases := []struct {
			name string
			raw  []byte
		}{
			{"empty", nil},
			{"short_header", make([]byte, 31)},
			{"bad_header_type", make([]byte, 64)},
			{"bad_signature", badSig},
			{"truncated_event2", append(buildTPM2EventLog(t), 0x07, 0x00, 0x00)},
			{"corrupt_sha256_digest", corruptDigest},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := parseTPM2PCR7DBAuthorities(tc.raw); err == nil {
					t.Fatalf("expected parse error for %s", tc.name)
				}
			})
		}
	})

	t.Run("malformed_db_authority_payload_fails_closed", func(t *testing.T) {
		appendRawAuthority := func(ev []byte) []byte {
			raw := buildTPM2EventLog(t)
			sum := sha256.Sum256(ev)
			var tail bytes.Buffer
			_ = binary.Write(&tail, binary.LittleEndian, uint32(pcrSecureBoot))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(evEFIVariableAuthority))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(2))
			_ = binary.Write(&tail, binary.LittleEndian, uint16(4))
			tail.Write(make([]byte, 20))
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA256))
			tail.Write(sum[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint32(len(ev)))
			tail.Write(ev)
			return append(raw, tail.Bytes()...)
		}

		// Trailing undeclared byte in db authority event.
		var trailing bytes.Buffer
		trailing.Write(efiSecDBGUIDWire[:])
		_ = binary.Write(&trailing, binary.LittleEndian, uint64(2))
		_ = binary.Write(&trailing, binary.LittleEndian, uint64(16+len(caA)))
		trailing.Write(uefiDBNameUTF16LE)
		trailing.Write(make([]byte, 16))
		trailing.Write(caA)
		trailing.WriteByte(0x99)
		if _, err := parseTPM2PCR7DBAuthorities(appendRawAuthority(trailing.Bytes())); err == nil {
			t.Fatalf("expected error for trailing undeclared byte in db authority event")
		}

		// Owner-only db authority payload (<= 16 bytes).
		var ownerOnly bytes.Buffer
		ownerOnly.Write(efiSecDBGUIDWire[:])
		_ = binary.Write(&ownerOnly, binary.LittleEndian, uint64(2))
		_ = binary.Write(&ownerOnly, binary.LittleEndian, uint64(16))
		ownerOnly.Write(uefiDBNameUTF16LE)
		ownerOnly.Write(make([]byte, 16))
		if _, err := parseTPM2PCR7DBAuthorities(appendRawAuthority(ownerOnly.Bytes())); err == nil {
			t.Fatalf("expected error for owner-only db authority event")
		}

		// UnicodeNameLength = (1<<63) to catch uint64*2 overflow.
		var overflow bytes.Buffer
		overflow.Write(efiSecDBGUIDWire[:])
		_ = binary.Write(&overflow, binary.LittleEndian, uint64(1)<<63)
		_ = binary.Write(&overflow, binary.LittleEndian, uint64(0))
		if _, err := parseTPM2PCR7DBAuthorities(appendRawAuthority(overflow.Bytes())); err == nil {
			t.Fatalf("expected overflow error")
		}
	})
}

func TestStatusPCR7Authority(t *testing.T) {
	logPath := func(h *testHarness) string {
		return filepath.Join(h.cfg.SysDir, "kernel", "security", "tpm0", "binary_bios_measurements")
	}

	t.Run("msi_fq0001_no_authority_events_fails_with_hint", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, logPath(h), buildTPM2EventLog(t), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure when PCR 7 has no db authority events:\n%s", h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, "FAIL  PCR 7 authority") || !strings.Contains(out, "Maximum Security") {
			t.Fatalf("expected PCR 7 authority FAIL with MSI hint, got:\n%s", out)
		}
	})

	t.Run("foreign_ca_only_fails", func(t *testing.T) {
		h := makePassingStatus(t)
		foreign := makeTestCert(t, "Foreign CA")
		writeFile(t, logPath(h), buildDBAuthorityEventLog(t, foreign.der), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure when only a foreign CA verified boot:\n%s", h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, "FAIL  PCR 7 authority") || !strings.Contains(out, "none matched Omarchy CA") {
			t.Fatalf("expected foreign-CA mismatch detail, got:\n%s", out)
		}
	})

	t.Run("omarchy_ca_alongside_oprom_ca_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		ms := makeTestCert(t, "Microsoft UEFI CA 2011")
		writeFile(t, logPath(h), buildDBAuthorityEventLog(t, ms.der, h.ca.der), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 when Omarchy CA is alongside GPU OpROM CA:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  PCR 7 authority") {
			t.Fatalf("missing PASS PCR 7 authority line:\n%s", h.stdout.String())
		}
	})

	t.Run("missing_event_log_fails", func(t *testing.T) {
		h := makePassingStatus(t)
		if err := os.Remove(logPath(h)); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure when binary_bios_measurements is missing:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "FAIL  PCR 7 authority") {
			t.Fatalf("expected PCR 7 authority FAIL:\n%s", h.stdout.String())
		}
	})

	t.Run("permission_denied_fails_with_sudo_hint", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root bypasses chmod 0000")
		}
		h := makePassingStatus(t)
		if err := os.Chmod(logPath(h), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(logPath(h), 0o644) })
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure on unreadable event log:\n%s", h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, "FAIL  PCR 7 authority") || !strings.Contains(out, "run with sudo") {
			t.Fatalf("expected permission-denied hint, got:\n%s", out)
		}
	})

	t.Run("malformed_event_log_fails", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, logPath(h), []byte("not-a-tpm-log"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure on malformed event log:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "FAIL  PCR 7 authority") {
			t.Fatalf("expected PCR 7 authority FAIL:\n%s", h.stdout.String())
		}
	})
}
