package main

import (
	"bytes"
	"crypto/sha1"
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

func buildTPM2EventLogWithAlgs(t *testing.T, withSHA256 bool, authorities ...testPCR7Authority) []byte {
	t.Helper()
	var buf bytes.Buffer

	// 1. Initial TCG_PCClientPCREvent (Spec ID Event03) with SHA-1 and optionally SHA-256.
	var spec bytes.Buffer
	spec.WriteString(tcgSpecIDEvent03Signature)
	_ = binary.Write(&spec, binary.LittleEndian, uint32(0)) // platformClass
	spec.Write([]byte{0, 2, 106, 2})                        // minor, major, errata, uintnSize
	algCount := uint32(1)
	if withSHA256 {
		algCount = 2
	}
	_ = binary.Write(&spec, binary.LittleEndian, algCount)
	_ = binary.Write(&spec, binary.LittleEndian, uint16(tpmAlgSHA1))
	_ = binary.Write(&spec, binary.LittleEndian, uint16(sha1.Size))
	if withSHA256 {
		_ = binary.Write(&spec, binary.LittleEndian, uint16(tpmAlgSHA256))
		_ = binary.Write(&spec, binary.LittleEndian, uint16(sha256.Size))
	}
	spec.WriteByte(0) // vendorInfoSize

	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // PCRIndex
	_ = binary.Write(&buf, binary.LittleEndian, uint32(evNoAction)) // EventType
	buf.Write(make([]byte, sha1.Size))                              // SHA-1 zero digest
	_ = binary.Write(&buf, binary.LittleEndian, uint32(spec.Len())) // EventSize
	buf.Write(spec.Bytes())

	writeEvent2 := func(pcr, evType uint32, eventData []byte) {
		sum1 := sha1.Sum(eventData)
		_ = binary.Write(&buf, binary.LittleEndian, pcr)
		_ = binary.Write(&buf, binary.LittleEndian, evType)
		_ = binary.Write(&buf, binary.LittleEndian, algCount) // Digests.Count
		_ = binary.Write(&buf, binary.LittleEndian, uint16(tpmAlgSHA1))
		buf.Write(sum1[:])
		if withSHA256 {
			sum256 := sha256.Sum256(eventData)
			_ = binary.Write(&buf, binary.LittleEndian, uint16(tpmAlgSHA256))
			buf.Write(sum256[:])
		}
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eventData)))
		buf.Write(eventData)
	}

	// Standard PCR 7 SecureBoot config event + separator (present even on MSI FQ0001).
	writeEvent2(7, 0x80000001, []byte("SecureBootConfig"))
	writeEvent2(7, 0x00000004, []byte{0, 0, 0, 0})

	for _, auth := range authorities {
		writeEvent2(7, evEFIVariableAuthority, buildPCR7AuthorityPayload(auth))
	}

	return buf.Bytes()
}

func buildTPM2EventLog(t *testing.T, authorities ...testPCR7Authority) []byte {
	t.Helper()
	return buildTPM2EventLogWithAlgs(t, true, authorities...)
}

func buildTPM2SHA1OnlyEventLog(t *testing.T, authorities ...testPCR7Authority) []byte {
	t.Helper()
	return buildTPM2EventLogWithAlgs(t, false, authorities...)
}

func buildPCR7AuthorityPayload(auth testPCR7Authority) []byte {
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
	return ev.Bytes()
}

func buildLegacyTCG12EventLog(t *testing.T, specSig string, authorities ...testPCR7Authority) []byte {
	t.Helper()
	var buf bytes.Buffer

	writeEvent1 := func(pcr, evType uint32, digest [sha1.Size]byte, eventData []byte) {
		_ = binary.Write(&buf, binary.LittleEndian, pcr)
		_ = binary.Write(&buf, binary.LittleEndian, evType)
		buf.Write(digest[:])
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eventData)))
		buf.Write(eventData)
	}

	if specSig != "" {
		var spec bytes.Buffer
		spec.WriteString(specSig)
		spec.Write(make([]byte, 9)) // 4B platformClass + 4B version/uintnSize + 1B vendorInfoSize=0
		writeEvent1(0, evNoAction, [sha1.Size]byte{}, spec.Bytes())
	} else {
		crtm := []byte("CRTM\x00")
		writeEvent1(0, 0x00000008, sha1.Sum(crtm), crtm)
	}

	cfg := []byte("SecureBootConfig")
	writeEvent1(7, 0x80000001, sha1.Sum(cfg), cfg)
	sep := []byte{0, 0, 0, 0}
	writeEvent1(7, 0x00000004, sha1.Sum(sep), sep)
	for _, auth := range authorities {
		ev := buildPCR7AuthorityPayload(auth)
		writeEvent1(7, evEFIVariableAuthority, sha1.Sum(ev), ev)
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

	t.Run("spec_id_event03_sha1_only_matches_db_authority", func(t *testing.T) {
		raw := buildTPM2SHA1OnlyEventLog(t,
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "dbx", data: caB},
		)
		certs, err := parseTPM2PCR7DBAuthorities(raw)
		if err != nil {
			t.Fatalf("unexpected error on SHA-1-only Spec ID Event03 log: %v", err)
		}
		if len(certs) != 1 || !bytes.Equal(certs[0], caA) {
			t.Fatalf("unexpected certs: %x", certs)
		}
	})

	t.Run("legacy_tcg12_sha1_without_spec_id_matches_db_authority", func(t *testing.T) {
		raw := buildLegacyTCG12EventLog(t, "",
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
			testPCR7Authority{guid: [16]byte{0x50, 0xab, 0x5d, 0x60}, name: "Shim", data: caB},
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caB},
		)
		certs, err := parseTPM2PCR7DBAuthorities(raw)
		if err != nil {
			t.Fatalf("unexpected error on legacy TCG 1.2 SHA-1 log: %v", err)
		}
		if len(certs) != 2 || !bytes.Equal(certs[0], caA) || !bytes.Equal(certs[1], caB) {
			t.Fatalf("unexpected certs: %x", certs)
		}
	})

	t.Run("legacy_tcg12_sha1_with_spec_id_event00_and_event02_matches_db_authority", func(t *testing.T) {
		for _, sig := range []string{tcgSpecIDEvent00Signature, tcgSpecIDEvent02Signature} {
			raw := buildLegacyTCG12EventLog(t, sig,
				testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
			)
			certs, err := parseTPM2PCR7DBAuthorities(raw)
			if err != nil {
				t.Fatalf("unexpected error on %q log: %v", sig, err)
			}
			if len(certs) != 1 || !bytes.Equal(certs[0], caA) {
				t.Fatalf("unexpected certs for %q: %x", sig, certs)
			}
		}
	})

	t.Run("legacy_tcg12_ev_no_action_nv_index_passes", func(t *testing.T) {
		// EDK2 emits EV_NO_ACTION records targeting NV indices (e.g. 0x01C40200).
		var nvEv bytes.Buffer
		_ = binary.Write(&nvEv, binary.LittleEndian, uint32(0x01C40200))
		_ = binary.Write(&nvEv, binary.LittleEndian, uint32(evNoAction))
		nvEv.Write(make([]byte, sha1.Size))
		_ = binary.Write(&nvEv, binary.LittleEndian, uint32(4))
		nvEv.WriteString("SPDM")

		raw := append(buildLegacyTCG12EventLog(t, "",
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
		), nvEv.Bytes()...)
		certs, err := parseTPM2PCR7DBAuthorities(raw)
		if err != nil {
			t.Fatalf("unexpected error on legacy log with EV_NO_ACTION NV index: %v", err)
		}
		if len(certs) != 1 || !bytes.Equal(certs[0], caA) {
			t.Fatalf("unexpected certs: %x", certs)
		}
	})

	t.Run("malformed_inputs_fail_closed", func(t *testing.T) {
		badSig := bytes.Clone(buildTPM2EventLog(t))
		badSig[32] ^= 0xff // flip Spec ID Event03 signature byte

		corruptDigest := bytes.Clone(buildDBAuthorityEventLog(t, caA))
		// Flip 1 byte in the last byte of the event payload so its SHA-256 digest no longer matches.
		corruptDigest[len(corruptDigest)-1] ^= 0x01

		// Dual-bank log where SHA-1 digest is valid but SHA-256 digest is corrupted (must not downgrade).
		dualCorruptSHA256 := func() []byte {
			raw := buildTPM2EventLog(t)
			ev := buildPCR7AuthorityPayload(testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA})
			sum1 := sha1.Sum(ev)
			sum256 := sha256.Sum256(ev)
			sum256[0] ^= 0xff
			var tail bytes.Buffer
			_ = binary.Write(&tail, binary.LittleEndian, uint32(pcrSecureBoot))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(evEFIVariableAuthority))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(2))
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA1))
			tail.Write(sum1[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA256))
			tail.Write(sum256[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint32(len(ev)))
			tail.Write(ev)
			return append(raw, tail.Bytes()...)
		}()

		// Dual-bank log where a PCR 7 event omits SHA-256 and carries only SHA-1 (must not downgrade).
		dualMissingSHA256 := func() []byte {
			raw := buildTPM2EventLog(t)
			ev := buildPCR7AuthorityPayload(testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA})
			sum1 := sha1.Sum(ev)
			var tail bytes.Buffer
			_ = binary.Write(&tail, binary.LittleEndian, uint32(pcrSecureBoot))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(evEFIVariableAuthority))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(1))
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA1))
			tail.Write(sum1[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint32(len(ev)))
			tail.Write(ev)
			return append(raw, tail.Bytes()...)
		}()

		// Dual-bank log where a PCR 7 event repeats SHA-1 twice instead of SHA-1 + SHA-256.
		dualDupSHA1 := func() []byte {
			raw := buildTPM2EventLog(t)
			ev := buildPCR7AuthorityPayload(testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA})
			sum1 := sha1.Sum(ev)
			var tail bytes.Buffer
			_ = binary.Write(&tail, binary.LittleEndian, uint32(pcrSecureBoot))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(evEFIVariableAuthority))
			_ = binary.Write(&tail, binary.LittleEndian, uint32(2))
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA1))
			tail.Write(sum1[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint16(tpmAlgSHA1))
			tail.Write(sum1[:])
			_ = binary.Write(&tail, binary.LittleEndian, uint32(len(ev)))
			tail.Write(ev)
			return append(raw, tail.Bytes()...)
		}()

		// Bare 16-byte Spec ID Event02 header (missing required fixed fields and vendorInfoSize).
		bareEvent02 := func() []byte {
			var buf bytes.Buffer
			_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(evNoAction))
			buf.Write(make([]byte, sha1.Size))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(16))
			buf.WriteString(tcgSpecIDEvent02Signature)
			return buf.Bytes()
		}()

		// Spec ID Event03 declaring SHA-1 with a wrong 16-byte digest length.
		wrongSHA1Size := func() []byte {
			var spec bytes.Buffer
			spec.WriteString(tcgSpecIDEvent03Signature)
			_ = binary.Write(&spec, binary.LittleEndian, uint32(0))
			spec.Write([]byte{0, 2, 106, 2})
			_ = binary.Write(&spec, binary.LittleEndian, uint32(1))
			_ = binary.Write(&spec, binary.LittleEndian, uint16(tpmAlgSHA1))
			_ = binary.Write(&spec, binary.LittleEndian, uint16(16))
			spec.WriteByte(0)

			var buf bytes.Buffer
			_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(evNoAction))
			buf.Write(make([]byte, sha1.Size))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(spec.Len()))
			buf.Write(spec.Bytes())

			ev := buildPCR7AuthorityPayload(testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA})
			_ = binary.Write(&buf, binary.LittleEndian, uint32(pcrSecureBoot))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(evEFIVariableAuthority))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
			_ = binary.Write(&buf, binary.LittleEndian, uint16(tpmAlgSHA1))
			buf.Write(make([]byte, 16))
			_ = binary.Write(&buf, binary.LittleEndian, uint32(len(ev)))
			buf.Write(ev)
			return buf.Bytes()
		}()

		corruptSHA1Event2 := bytes.Clone(buildTPM2SHA1OnlyEventLog(t,
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
		))
		corruptSHA1Event2[len(corruptSHA1Event2)-1] ^= 0x01

		corruptLegacySHA1 := bytes.Clone(buildLegacyTCG12EventLog(t, "",
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: caA},
		))
		corruptLegacySHA1[len(corruptLegacySHA1)-1] ^= 0x01

		badLegacyPCR := bytes.Clone(buildLegacyTCG12EventLog(t, ""))
		binary.LittleEndian.PutUint32(badLegacyPCR[0:4], 24)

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
			{"dual_bank_corrupt_sha256_valid_sha1", dualCorruptSHA256},
			{"dual_bank_missing_sha256_valid_sha1", dualMissingSHA256},
			{"dual_bank_duplicate_sha1", dualDupSHA1},
			{"bare_spec_id_event02", bareEvent02},
			{"wrong_sha1_digest_size", wrongSHA1Size},
			{"corrupt_sha1_event2_digest", corruptSHA1Event2},
			{"corrupt_legacy_sha1_digest", corruptLegacySHA1},
			{"legacy_out_of_range_pcr", badLegacyPCR},
			{"truncated_legacy_event1", append(buildLegacyTCG12EventLog(t, ""), 0x07, 0x00, 0x00)},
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

	loadMSCert := func(t *testing.T, file string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", "microsoft-db", file))
		if err != nil {
			t.Fatalf("read Microsoft test cert %s: %v", file, err)
		}
		return data
	}

	t.Run("omarchy_ca_alongside_oprom_ca_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		msDER := loadMSCert(t, "MicCorUEFCA2011_2011-06-27.der")
		writeFile(t, logPath(h), buildDBAuthorityEventLog(t, msDER, h.ca.der), 0o644)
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

	t.Run("sha1_only_spec_id_event03_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, logPath(h), buildTPM2SHA1OnlyEventLog(t,
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: h.ca.der},
		), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 for SHA-1-only Spec ID Event03 log:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  PCR 7 authority") {
			t.Fatalf("missing PASS PCR 7 authority line:\n%s", h.stdout.String())
		}
	})

	t.Run("legacy_tcg12_sha1_log_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, logPath(h), buildLegacyTCG12EventLog(t, "",
			testPCR7Authority{guid: efiSecDBGUIDWire, name: "db", data: h.ca.der},
		), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 for legacy TCG 1.2 SHA-1 log:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  PCR 7 authority") {
			t.Fatalf("missing PASS PCR 7 authority line:\n%s", h.stdout.String())
		}
	})

	t.Run("standard_microsoft_cas_pass", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			file string
		}{
			{"Microsoft Corporation UEFI CA 2011", "MicCorUEFCA2011_2011-06-27.der"},
			{"Microsoft UEFI CA 2023", "microsoft-uefi-ca-2023.der"},
			{"Microsoft Windows Production PCA 2011", "MicWinProPCA2011_2011-10-19.der"},
			{"Windows UEFI CA 2023", "windows-uefi-ca-2023.der"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := makePassingStatus(t)
				msDER := loadMSCert(t, tc.file)
				writeFile(t, logPath(h), buildDBAuthorityEventLog(t, h.ca.der, msDER), 0o644)
				if rc := run([]string{"status"}, h.cfg); rc != 0 {
					t.Fatalf("expected status 0 for %s:\n%s", tc.name, h.stdout.String())
				}
				want := "PASS  PCR 7 authority        Omarchy CA verified by firmware\n"
				if !strings.Contains(h.stdout.String(), want) {
					t.Fatalf("expected PASS line %q, got:\n%s", want, h.stdout.String())
				}
			})
		}
	})

	t.Run("spoofed_microsoft_cn_fails_closed", func(t *testing.T) {
		h := makePassingStatus(t)
		spoofed := makeTestCert(t, "Microsoft UEFI CA 2023")
		writeFile(t, logPath(h), buildDBAuthorityEventLog(t, h.ca.der, spoofed.der), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure for spoofed Microsoft CN cert:\n%s", h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, "FAIL  PCR 7 authority") ||
			!strings.Contains(out, "Microsoft UEFI CA 2023 (untrusted sha256:") {
			t.Fatalf("expected untrusted sha256 detail for spoofed Microsoft CN, got:\n%s", out)
		}
	})

	t.Run("ms_option_rom_2023_fails", func(t *testing.T) {
		optROMDER := loadMSCert(t, "microsoft-option-rom-uefi-ca-2023.der")
		for _, order := range []struct {
			name         string
			omarchyFirst bool
		}{
			{"before_omarchy", false},
			{"after_omarchy", true},
		} {
			t.Run(order.name, func(t *testing.T) {
				h := makePassingStatus(t)
				certs := [][]byte{optROMDER, h.ca.der}
				if order.omarchyFirst {
					certs = [][]byte{h.ca.der, optROMDER}
				}
				writeFile(t, logPath(h), buildDBAuthorityEventLog(t, certs...), 0o644)
				if rc := run([]string{"status"}, h.cfg); rc == 0 {
					t.Fatalf("expected status failure when Microsoft Option ROM UEFI CA 2023 is in PCR 7:\n%s", h.stdout.String())
				}
				out := h.stdout.String()
				if !strings.Contains(out, "FAIL  PCR 7 authority") ||
					!strings.Contains(out, "Microsoft Option ROM UEFI CA 2023") ||
					!strings.Contains(out, "Easy Anti-Cheat") {
					t.Fatalf("expected PCR 7 FAIL naming Option ROM CA 2023 and EAC hint, got:\n%s", out)
				}
			})
		}
	})

	t.Run("unexpected_authorities_fail_closed", func(t *testing.T) {
		h := makePassingStatus(t)
		sbctlDB := makeTestCert(t, "Database Key")
		customDB := makeTestCert(t, "Workstation Local DB")
		oem := makeTestCert(t, "Dell Inc. UEFI CA")
		unnamed := makeTestCert(t, "")
		rawHash := bytes.Repeat([]byte{0xab}, sha256.Size)
		writeFile(t, logPath(h), buildDBAuthorityEventLog(t,
			h.ca.der, sbctlDB.der, customDB.der, oem.der, oem.der, unnamed.der, rawHash,
		), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure for unexpected PCR 7 authorities:\n%s", h.stdout.String())
		}
		out := h.stdout.String()
		for _, want := range []string{
			"FAIL  PCR 7 authority",
			"Database Key",
			"Workstation Local DB",
			"Dell Inc. UEFI CA",
			"unnamed cert (sha256:",
			"non-X.509/hash entry (sha256:",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in output:\n%s", want, out)
			}
		}
		if strings.Count(out, "Dell Inc. UEFI CA") != 1 {
			t.Fatalf("expected deduplicated OEM CA, got:\n%s", out)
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
