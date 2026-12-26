package main

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // TCG 1.2 and SHA-1-only TPM 2.0 event logs carry SHA-1 PCR digests
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	pcrSecureBoot             = 7
	tpmMaxPCRs                = 24
	evNoAction                = 0x00000003
	evEFIVariableAuthority    = 0x800000e0
	tpmAlgSHA1                = 0x0004
	tpmAlgSHA256              = 0x000b
	tcgSpecIDEvent00Signature = "Spec ID Event00\x00"
	tcgSpecIDEvent02Signature = "Spec ID Event02\x00"
	tcgSpecIDEvent03Signature = "Spec ID Event03\x00"
	msOptionROMUEFICA2023CN   = "Microsoft Option ROM UEFI CA 2023"
	sbctlDefaultDBCN          = "Database Key"
)

// EFI_IMAGE_SECURITY_DATABASE_GUID = d719b2cb-3d3a-4596-a3bc-dad00e67656f in UEFI wire order.
var efiSecDBGUIDWire = [16]byte{
	0xcb, 0xb2, 0x19, 0xd7,
	0x3a, 0x3d,
	0x96, 0x45,
	0xa3, 0xbc,
	0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
}

// UEFI variable name "db" in UTF-16LE without NUL terminator (TCG PC Client PFP 1.06 §3.3.4.8).
var uefiDBNameUTF16LE = []byte("d\x00b\x00")

// parsePCR7DBAuthorityCert validates a PCR 7 EV_EFI_VARIABLE_AUTHORITY payload
// and returns the X.509 DER certificate when it belongs to UEFI variable db and
// its digest matches eventData under alg (tpmAlgSHA256 or tpmAlgSHA1).
func parsePCR7DBAuthorityCert(eventData []byte, alg uint16, digest []byte) ([]byte, bool, error) {
	eventSize := uint64(len(eventData))
	// UEFI_VARIABLE_DATA: VariableName[16], UnicodeNameLength(u64), VariableDataLength(u64),
	// UnicodeName[UnicodeNameLength*2], VariableData[VariableDataLength].
	if eventSize < 32 {
		return nil, false, fmt.Errorf("truncated UEFI_VARIABLE_DATA (%d bytes) in PCR 7 authority event", eventSize)
	}
	varGUID := eventData[:16]
	nameChars := binary.LittleEndian.Uint64(eventData[16:24])
	dataLen := binary.LittleEndian.Uint64(eventData[24:32])
	rem := eventSize - 32
	if nameChars > rem/2 {
		return nil, false, fmt.Errorf("UEFI_VARIABLE_DATA UnicodeNameLength %d exceeds payload (%d bytes)", nameChars, rem)
	}
	nameBytes := nameChars * 2
	if dataLen > rem-nameBytes {
		return nil, false, fmt.Errorf("UEFI_VARIABLE_DATA VariableDataLength %d exceeds payload (%d bytes)", dataLen, rem-nameBytes)
	}
	varName := eventData[32 : 32+nameBytes]
	if !bytes.Equal(varGUID, efiSecDBGUIDWire[:]) || !bytes.Equal(varName, uefiDBNameUTF16LE) {
		return nil, false, nil
	}
	if dataLen != rem-nameBytes {
		return nil, false, fmt.Errorf("trailing bytes in PCR 7 db authority event (%d declared, %d present)", dataLen, rem-nameBytes)
	}
	varData := eventData[32+nameBytes : 32+nameBytes+dataLen]
	if len(varData) <= 16 {
		return nil, false, fmt.Errorf("truncated EFI_SIGNATURE_DATA (%d bytes) in PCR 7 db authority event", len(varData))
	}
	switch alg {
	case tpmAlgSHA256:
		if len(digest) != sha256.Size {
			return nil, false, errors.New("PCR 7 db authority event missing valid SHA-256 digest")
		}
		want := sha256.Sum256(eventData)
		if !bytes.Equal(digest, want[:]) {
			return nil, false, errors.New("PCR 7 db authority event SHA-256 digest mismatch")
		}
	case tpmAlgSHA1:
		if len(digest) != sha1.Size {
			return nil, false, errors.New("PCR 7 db authority event missing valid SHA-1 digest")
		}
		want := sha1.Sum(eventData) //nolint:gosec // SHA-1 digest required for TCG 1.2 and SHA-1-only TPM 2.0 event logs
		if !bytes.Equal(digest, want[:]) {
			return nil, false, errors.New("PCR 7 db authority event SHA-1 digest mismatch")
		}
	default:
		return nil, false, fmt.Errorf("unsupported PCR 7 db authority digest algorithm 0x%x", alg)
	}
	// VariableData is EFI_SIGNATURE_DATA: SignatureOwner[16] + SignatureData.
	return varData[16:], true, nil
}

// parseLegacySHA1PCR7DBAuthorities parses fixed 32-byte TCG_PCClientPCREvent
// records (EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2) and extracts verified PCR 7 db
// authority certificates.
func parseLegacySHA1PCR7DBAuthorities(raw []byte) ([][]byte, error) {
	total := uint64(len(raw))
	var certs [][]byte
	var off uint64
	for off < total {
		if total-off < 32 {
			return nil, fmt.Errorf("truncated TCG_PCClientPCREvent header at offset %d", off)
		}
		pcrIndex := binary.LittleEndian.Uint32(raw[off : off+4])
		eventType := binary.LittleEndian.Uint32(raw[off+4 : off+8])
		sha1Digest := raw[off+8 : off+28]
		eventSize := uint64(binary.LittleEndian.Uint32(raw[off+28 : off+32]))
		off += 32

		if eventType == 0 {
			return nil, fmt.Errorf("unexpected TPM event type 0x0 (PCR %d) at offset %d", pcrIndex, off-32)
		}
		if eventType != evNoAction && pcrIndex >= tpmMaxPCRs {
			return nil, fmt.Errorf("invalid PCR index %d in TCG_PCClientPCREvent at offset %d", pcrIndex, off-32)
		}
		if total-off < eventSize {
			return nil, fmt.Errorf("truncated TCG_PCClientPCREvent payload (%d bytes) at offset %d", eventSize, off)
		}
		eventData := raw[off : off+eventSize]
		off += eventSize

		if pcrIndex != pcrSecureBoot || eventType != evEFIVariableAuthority {
			continue
		}
		cert, ok, err := parsePCR7DBAuthorityCert(eventData, tpmAlgSHA1, sha1Digest)
		if err != nil {
			return nil, err
		}
		if ok {
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

// parseTPM2PCR7DBAuthorities parses a firmware TPM event log
// (/sys/kernel/security/tpm0/binary_bios_measurements) in either TCG 2.0 Crypto
// Agile format (Spec ID Event03, SHA-256 or SHA-1 digests) or legacy TCG 1.2
// SHA-1 format (EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2) and returns the X.509 DER
// certificate payloads from every verified PCR 7 EV_EFI_VARIABLE_AUTHORITY
// event for UEFI variable db (EFI_IMAGE_SECURITY_DATABASE).
func parseTPM2PCR7DBAuthorities(raw []byte) ([][]byte, error) {
	total := uint64(len(raw))
	if total < 32 {
		return nil, fmt.Errorf("TPM event log too short (%d bytes)", len(raw))
	}

	// First entry is a legacy SHA-1 TCG_PCClientPCREvent. In TCG 2.0 Crypto Agile
	// logs it carries TCG_EfiSpecIdEvent ("Spec ID Event03"); legacy TCG 1.2 logs
	// either carry "Spec ID Event00"/"Spec ID Event02" or begin directly with a
	// measured event (Linux drivers/firmware/efi/libstub/tpm.c falls back to
	// EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2 when firmware lacks TCG 2.0 log format).
	headerPCR := binary.LittleEndian.Uint32(raw[0:4])
	headerType := binary.LittleEndian.Uint32(raw[4:8])
	specSize := uint64(binary.LittleEndian.Uint32(raw[28:32]))
	if headerPCR != 0 || headerType != evNoAction {
		return parseLegacySHA1PCR7DBAuthorities(raw)
	}
	if specSize < 16 || specSize > total-32 {
		return nil, fmt.Errorf("invalid TCG_EfiSpecIdEvent size %d (total %d)", specSize, total)
	}
	spec := raw[32 : 32+specSize]
	sig := string(spec[:16])
	if sig == tcgSpecIDEvent00Signature || sig == tcgSpecIDEvent02Signature {
		// TCG_PCClientSpecIdEventStruct (Event00) and TCG_EfiSpecIdEventStruct (Event02)
		// both have a 24-byte fixed prefix followed by 1-byte vendorInfoSize at offset 24.
		if specSize < 25 {
			return nil, fmt.Errorf("truncated %q header (%d bytes)", sig, specSize)
		}
		if vendorSize := uint64(spec[24]); vendorSize > specSize-25 {
			return nil, fmt.Errorf("truncated %q vendorInfo (%d bytes)", sig, vendorSize)
		}
		return parseLegacySHA1PCR7DBAuthorities(raw[32+specSize:])
	}
	if sig != tcgSpecIDEvent03Signature {
		return nil, fmt.Errorf("unsupported TPM event log signature %q", spec[:16])
	}
	if specSize < 28 {
		return nil, fmt.Errorf("invalid TCG_EfiSpecIdEvent size %d (total %d)", specSize, total)
	}

	numAlgs := uint64(binary.LittleEndian.Uint32(spec[24:28]))
	if numAlgs == 0 || numAlgs > (specSize-28)/4 {
		return nil, fmt.Errorf("invalid TPM algorithm count %d in Spec ID Event03", numAlgs)
	}
	algSizes := make(map[uint16]uint16, min(numAlgs, 16))
	for i := range numAlgs {
		pos := 28 + i*4
		algID := binary.LittleEndian.Uint16(spec[pos : pos+2])
		dsize := binary.LittleEndian.Uint16(spec[pos+2 : pos+4])
		if dsize == 0 {
			return nil, fmt.Errorf("zero digest size for TPM algorithm 0x%x", algID)
		}
		if _, dup := algSizes[algID]; dup {
			return nil, fmt.Errorf("duplicate TPM algorithm 0x%x in Spec ID Event03", algID)
		}
		algSizes[algID] = dsize
	}
	vendorOff := 28 + numAlgs*4
	if vendorOff >= specSize {
		return nil, errors.New("truncated TCG_EfiSpecIdEvent vendorInfoSize")
	}
	vendorSize := uint64(spec[vendorOff])
	if vendorSize > specSize-vendorOff-1 {
		return nil, fmt.Errorf("truncated TCG_EfiSpecIdEvent vendorInfo (%d bytes)", vendorSize)
	}

	wantAlg := uint16(tpmAlgSHA1)
	if _, ok := algSizes[tpmAlgSHA256]; ok {
		wantAlg = tpmAlgSHA256
	} else if _, ok := algSizes[tpmAlgSHA1]; !ok {
		return nil, errors.New("event log Spec ID Event03 declares neither SHA-256 nor SHA-1")
	}

	var certs [][]byte
	seenAlgs := make(map[uint16]struct{}, len(algSizes))
	off := 32 + specSize
	for off < total {
		if total-off < 12 {
			return nil, fmt.Errorf("truncated TCG_PCR_EVENT2 header at offset %d", off)
		}
		pcrIndex := binary.LittleEndian.Uint32(raw[off : off+4])
		eventType := binary.LittleEndian.Uint32(raw[off+4 : off+8])
		digestCount := binary.LittleEndian.Uint32(raw[off+8 : off+12])
		off += 12

		if uint64(digestCount) > uint64(len(algSizes)) {
			return nil, fmt.Errorf("invalid digest count %d at offset %d (max %d)", digestCount, off, len(algSizes))
		}
		if digestCount == 0 && eventType != evNoAction {
			return nil, fmt.Errorf("zero digests for event type 0x%x at offset %d", eventType, off)
		}
		clear(seenAlgs)
		var wantDigest []byte
		for range digestCount {
			if total-off < 2 {
				return nil, fmt.Errorf("truncated digest algorithm ID at offset %d", off)
			}
			algID := binary.LittleEndian.Uint16(raw[off : off+2])
			off += 2
			dsize, ok := algSizes[algID]
			if !ok {
				return nil, fmt.Errorf("unknown TPM digest algorithm 0x%x at offset %d", algID, off)
			}
			if _, dup := seenAlgs[algID]; dup {
				return nil, fmt.Errorf("duplicate TPM digest algorithm 0x%x at offset %d", algID, off)
			}
			seenAlgs[algID] = struct{}{}
			if total-off < uint64(dsize) {
				return nil, fmt.Errorf("truncated digest payload (%d bytes) at offset %d", dsize, off)
			}
			if algID == wantAlg {
				wantDigest = raw[off : off+uint64(dsize)]
			}
			off += uint64(dsize)
		}

		if total-off < 4 {
			return nil, fmt.Errorf("truncated event size at offset %d", off)
		}
		eventSize := uint64(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		if total-off < eventSize {
			return nil, fmt.Errorf("truncated event payload (%d bytes) at offset %d", eventSize, off)
		}
		eventData := raw[off : off+eventSize]
		off += eventSize

		if pcrIndex != pcrSecureBoot || eventType != evEFIVariableAuthority {
			continue
		}
		cert, ok, err := parsePCR7DBAuthorityCert(eventData, wantAlg, wantDigest)
		if err != nil {
			return nil, err
		}
		if ok {
			certs = append(certs, cert)
		}
	}

	return certs, nil
}

func isAllowedMicrosoftPCR7CA(cn string) bool {
	switch cn {
	case "Microsoft Corporation UEFI CA 2011",
		"Microsoft UEFI CA 2023",
		"Microsoft Windows Production PCA 2011",
		"Windows UEFI CA 2023":
		return true
	default:
		return false
	}
}

func appendUnique(dst []string, val string) []string {
	if slices.Contains(dst, val) {
		return dst
	}
	return append(dst, val)
}

func describePCR7Authority(cert []byte) (cn, label string, isX509 bool) {
	sum := sha256.Sum256(cert)
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		return "", fmt.Sprintf("non-X.509/hash entry (sha256:%x)", sum[:6]), false
	}
	cn = strings.TrimSpace(parsed.Subject.CommonName)
	if cn == "" {
		return "", fmt.Sprintf("unnamed cert (sha256:%x)", sum[:6]), true
	}
	return cn, cn, true
}

func localSBCTLDBCert(c *Config) []byte {
	_, _, dbPubkey, err := resolveSBCTLConfig(c)
	if err != nil {
		return nil
	}
	pemBytes, err := readSystemFile(dbPubkey)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return nil
	}
	return block.Bytes
}

func evaluatePCR7Authorities(certs [][]byte, caDER, localSBCTLDBDER []byte) (bool, string) {
	if len(certs) == 0 {
		return false, "no PCR 7 db authority events; cannot confirm firmware verified boot images (on MSI boards, set Secure Boot Preset to Maximum Security or Image Execution Policy to Deny Execute)"
	}

	var hasOmarchy bool
	var other [][]byte
	seen := make(map[[sha256.Size]byte]struct{}, len(certs))
	for _, cert := range certs {
		if bytes.Equal(cert, caDER) {
			hasOmarchy = true
			continue
		}
		sum := sha256.Sum256(cert)
		if _, dup := seen[sum]; dup {
			continue
		}
		seen[sum] = struct{}{}
		other = append(other, cert)
	}

	if !hasOmarchy {
		labels := make([]string, 0, len(other))
		for _, cert := range other {
			_, label, _ := describePCR7Authority(cert)
			labels = appendUnique(labels, label)
		}
		return false, fmt.Sprintf("%d PCR 7 db authority event(s), none matched Omarchy CA (%s)", len(certs), strings.Join(labels, ", "))
	}

	var rejected []string
	var extra []string
	for _, cert := range other {
		cn, label, isX509 := describePCR7Authority(cert)
		switch {
		case len(localSBCTLDBDER) > 0 && bytes.Equal(cert, localSBCTLDBDER):
			msg := "local sbctl db key"
			if cn != "" {
				msg += " (" + cn + ")"
			}
			rejected = appendUnique(rejected, msg)
		case !isX509:
			rejected = appendUnique(rejected, label+" (binary verified by raw hash or non-X.509 db entry)")
		case cn == "":
			rejected = appendUnique(rejected, label+" (certificate missing Subject Common Name)")
		case cn == sbctlDefaultDBCN:
			rejected = appendUnique(rejected, "local sbctl db key ("+sbctlDefaultDBCN+")")
		case cn == msOptionROMUEFICA2023CN:
			rejected = appendUnique(rejected, msOptionROMUEFICA2023CN+" (rejected by Easy Anti-Cheat; typically an add-in NIC or GPU Option ROM)")
		case isAllowedMicrosoftPCR7CA(cn):
			// Standard Microsoft UEFI CAs (GPU Option ROMs, Windows) are normal.
		default:
			// Named third-party X.509 CAs (such as OEM Option ROM CAs shipped in
			// laptop or ARM firmware dbDefault) are surfaced in PASS detail rather
			// than failed so working hardware is never false-failed while keeping
			// unexpected authorities visible for diagnosis.
			extra = appendUnique(extra, label)
		}
	}

	if len(rejected) > 0 {
		detail := "Omarchy CA verified, but PCR 7 also saw " + strings.Join(rejected, "; ")
		if len(extra) > 0 {
			detail += "; also saw: " + strings.Join(extra, ", ")
		}
		return false, detail
	}
	if len(extra) > 0 {
		return true, "Omarchy CA verified by firmware (also saw: " + strings.Join(extra, ", ") + ")"
	}
	return true, "Omarchy CA verified by firmware"
}

// checkPCR7Authority reads the kernel TPM event log and inspects all PCR 7
// EV_EFI_VARIABLE_AUTHORITY measurements for db, requiring caDER and flagging
// incompatible or unexpected extra authorities.
func checkPCR7Authority(c *Config, caDER []byte) (bool, string) {
	logPath := filepath.Join(c.SysDir, "kernel", "security", "tpm0", "binary_bios_measurements")
	raw, err := readSystemFile(logPath)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return false, logPath + " (permission denied; run with sudo)"
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, "TPM event log missing (" + logPath + ")"
		}
		return false, err.Error()
	}
	certs, err := parseTPM2PCR7DBAuthorities(raw)
	if err != nil {
		return false, err.Error()
	}
	var localDBDER []byte
	if slices.ContainsFunc(certs, func(cert []byte) bool { return !bytes.Equal(cert, caDER) }) {
		localDBDER = localSBCTLDBCert(c)
	}
	return evaluatePCR7Authorities(certs, caDER, localDBDER)
}
