package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	pcrSecureBoot             = 7
	evNoAction                = 0x00000003
	evEFIVariableAuthority    = 0x800000e0
	tpmAlgSHA256              = 0x000b
	tcgSpecIDEvent03Signature = "Spec ID Event03\x00"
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

// parseTPM2PCR7DBAuthorities parses a TCG PC Client PFP TPM 2.0 Crypto Agile
// event log (/sys/kernel/security/tpm0/binary_bios_measurements) and returns
// the X.509 DER certificate payloads from every PCR 7 EV_EFI_VARIABLE_AUTHORITY
// event for UEFI variable db (EFI_IMAGE_SECURITY_DATABASE) whose SHA-256 event
// digest matches its UEFI_VARIABLE_DATA payload.
func parseTPM2PCR7DBAuthorities(raw []byte) ([][]byte, error) {
	total := uint64(len(raw))
	if total < 32 {
		return nil, fmt.Errorf("TPM event log too short (%d bytes)", len(raw))
	}

	// First entry is the legacy SHA-1 TCG_PCClientPCREvent carrying TCG_EfiSpecIdEvent.
	headerPCR := binary.LittleEndian.Uint32(raw[0:4])
	headerType := binary.LittleEndian.Uint32(raw[4:8])
	specSize := uint64(binary.LittleEndian.Uint32(raw[28:32]))
	if headerPCR != 0 || headerType != evNoAction {
		return nil, fmt.Errorf("unexpected TPM event log header (PCR %d, type 0x%x)", headerPCR, headerType)
	}
	if specSize < 28 || specSize > total-32 {
		return nil, fmt.Errorf("invalid TCG_EfiSpecIdEvent size %d (total %d)", specSize, total)
	}
	spec := raw[32 : 32+specSize]
	if string(spec[:16]) != tcgSpecIDEvent03Signature {
		return nil, fmt.Errorf("unsupported TPM event log signature %q", spec[:16])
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

	var certs [][]byte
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
		var sha256Digest []byte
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
			if total-off < uint64(dsize) {
				return nil, fmt.Errorf("truncated digest payload (%d bytes) at offset %d", dsize, off)
			}
			if algID == tpmAlgSHA256 {
				sha256Digest = raw[off : off+uint64(dsize)]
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

		// UEFI_VARIABLE_DATA: VariableName[16], UnicodeNameLength(u64), VariableDataLength(u64),
		// UnicodeName[UnicodeNameLength*2], VariableData[VariableDataLength].
		if eventSize < 32 {
			return nil, fmt.Errorf("truncated UEFI_VARIABLE_DATA (%d bytes) in PCR 7 authority event", eventSize)
		}
		varGUID := eventData[:16]
		nameChars := binary.LittleEndian.Uint64(eventData[16:24])
		dataLen := binary.LittleEndian.Uint64(eventData[24:32])
		rem := eventSize - 32
		if nameChars > rem/2 {
			return nil, fmt.Errorf("UEFI_VARIABLE_DATA UnicodeNameLength %d exceeds payload (%d bytes)", nameChars, rem)
		}
		nameBytes := nameChars * 2
		if dataLen > rem-nameBytes {
			return nil, fmt.Errorf("UEFI_VARIABLE_DATA VariableDataLength %d exceeds payload (%d bytes)", dataLen, rem-nameBytes)
		}
		varName := eventData[32 : 32+nameBytes]
		if !bytes.Equal(varGUID, efiSecDBGUIDWire[:]) || !bytes.Equal(varName, uefiDBNameUTF16LE) {
			continue
		}
		if dataLen != rem-nameBytes {
			return nil, fmt.Errorf("trailing bytes in PCR 7 db authority event (%d declared, %d present)", dataLen, rem-nameBytes)
		}
		varData := eventData[32+nameBytes : 32+nameBytes+dataLen]
		if len(varData) <= 16 {
			return nil, fmt.Errorf("truncated EFI_SIGNATURE_DATA (%d bytes) in PCR 7 db authority event", len(varData))
		}
		if len(sha256Digest) != sha256.Size {
			return nil, errors.New("PCR 7 db authority event missing SHA-256 digest")
		}
		want := sha256.Sum256(eventData)
		if !bytes.Equal(sha256Digest, want[:]) {
			return nil, errors.New("PCR 7 db authority event SHA-256 digest mismatch")
		}
		// VariableData is EFI_SIGNATURE_DATA: SignatureOwner[16] + SignatureData.
		certs = append(certs, varData[16:])
	}

	return certs, nil
}

// checkPCR7Authority reads the kernel TPM 2.0 event log and checks whether
// firmware recorded an EV_EFI_VARIABLE_AUTHORITY measurement in PCR 7 showing
// that caDER from db verified a booted image.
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
	for _, cert := range certs {
		if bytes.Equal(cert, caDER) {
			return true, "Omarchy CA verified by firmware"
		}
	}
	if len(certs) == 0 {
		return false, "no PCR 7 db authority events; cannot confirm firmware verified boot images (on MSI boards, set Secure Boot Preset to Maximum Security or Image Execution Policy to Deny Execute)"
	}
	return false, fmt.Sprintf("%d PCR 7 db authority event(s), none matched Omarchy CA", len(certs))
}
