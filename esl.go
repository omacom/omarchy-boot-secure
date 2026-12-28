package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	efiGlobalGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	efiSecDBGUID  = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
)

// EFI_CERT_X509_GUID = a5c059a1-94e4-4aa7-87b5-ab155c2bf072 in UEFI wire order.
var efiCertX509GUID = [16]byte{
	0xa1, 0x59, 0xc0, 0xa5,
	0xe4, 0x94,
	0xa7, 0x4a,
	0x87, 0xb5,
	0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
}

// efivarBool reads a 1-byte UEFI boolean variable (4-byte attributes + 0 or 1).
func efivarBool(c *Config, name string) (byte, error) {
	path := filepath.Join(c.EFIVarsDir, name+"-"+efiGlobalGUID)
	raw, err := readSystemFile(path)
	if err != nil {
		return 0, err
	}
	if len(raw) != 5 {
		return 0, fmt.Errorf("efivar %s has unexpected length %d (want 5)", path, len(raw))
	}
	if raw[4] != 0 && raw[4] != 1 {
		return 0, fmt.Errorf("efivar %s has invalid boolean value %d", path, raw[4])
	}
	return raw[4], nil
}

// keyWriteMode describes what the firmware currently permits and how keys have
// to be enrolled.
type keyWriteMode int

const (
	keyWriteUser  keyWriteMode = iota // SetupMode=0: append the CA to db only.
	keyWriteSetup                     // SetupMode=1: sbctl enrolls PK, KEK and db.
	keyWriteAudit                     // SetupMode hidden with no PK: Audit Mode.
)

// firmwareKeyWriteMode reads the firmware state and decides how enrollment
// must proceed. Some firmware (for example the Dell InsydeH2O build on the XPS
// 13 DX13260) cannot reach Setup Mode at all: clearing the keys leaves Audit
// Mode with no Platform Key and no SetupMode variable. Audit Mode permits
// unauthenticated policy writes, but sbctl refuses when SetupMode is
// unreadable, so that case needs the export-and-write path (keyWriteAudit).
func firmwareKeyWriteMode(c *Config) (keyWriteMode, error) {
	setupMode, err := efivarBool(c, "SetupMode")
	if err == nil {
		if setupMode == 1 {
			return keyWriteSetup, nil
		}
		// Some firmware reports SetupMode=0 while exposing AuditMode=1 with no PK.
		if auditMode, aErr := efivarBool(c, "AuditMode"); aErr == nil && auditMode == 1 {
			if present, pkErr := pkPresent(c); pkErr == nil && !present {
				if secureBoot, sbErr := efivarBool(c, "SecureBoot"); sbErr == nil && secureBoot == 0 {
					return keyWriteAudit, nil
				}
			}
		}
		return keyWriteUser, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return keyWriteUser, err
	}
	// SetupMode is absent. That is only safe while firmware is not enforcing
	// and no Platform Key is enrolled, which is the Audit Mode state. A PK
	// variable that exists but cannot be parsed still counts as enrolled, and
	// an unreadable PK is an unknown state rather than permission to write.
	present, pkErr := pkPresent(c)
	if pkErr != nil {
		return keyWriteUser, pkErr
	}
	if present {
		return keyWriteUser, err
	}
	if secureBoot, sbErr := efivarBool(c, "SecureBoot"); sbErr == nil && secureBoot == 0 {
		return keyWriteAudit, nil
	}
	return keyWriteUser, err
}

// pkPresent reports whether a Platform Key variable exists. Anything other
// than "not found" is an unknown firmware state and is returned to the caller.
func pkPresent(c *Config) (bool, error) {
	_, err := os.Stat(filepath.Join(c.EFIVarsDir, "PK-"+efiGlobalGUID))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// parseESLCerts parses UEFI EFI_SIGNATURE_LIST structures from an efivarfs
// payload (4-byte attribute prefix + concatenated EFI_SIGNATURE_LIST records)
// and returns every X.509 DER certificate entry.
func parseESLCerts(raw []byte) ([][]byte, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("efivar signature database too short (%d bytes)", len(raw))
	}
	body := raw[4:]
	var certs [][]byte
	off := uint64(0)
	total := uint64(len(body))

	for off < total {
		if total-off < 28 {
			return nil, fmt.Errorf("truncated EFI_SIGNATURE_LIST header at offset %d", off)
		}
		sigType := body[off : off+16]
		listSize := uint64(binary.LittleEndian.Uint32(body[off+16 : off+20]))
		headerSize := uint64(binary.LittleEndian.Uint32(body[off+20 : off+24]))
		sigSize := uint64(binary.LittleEndian.Uint32(body[off+24 : off+28]))

		if listSize < 28 || off+listSize > total {
			return nil, fmt.Errorf("invalid EFI_SIGNATURE_LIST size %d at offset %d (total %d)", listSize, off, total)
		}
		if 28+headerSize > listSize {
			return nil, fmt.Errorf("invalid EFI_SIGNATURE_LIST header size %d (list size %d) at offset %d", headerSize, listSize, off)
		}
		if headerSize != 0 && bytes.Equal(sigType, efiCertX509GUID[:]) {
			return nil, fmt.Errorf("invalid EFI_CERT_X509_GUID header size %d at offset %d (want 0)", headerSize, off)
		}

		dataStart := off + 28 + headerSize
		dataEnd := off + listSize
		entriesLen := dataEnd - dataStart

		if entriesLen > 0 {
			if sigSize <= 16 || entriesLen%sigSize != 0 {
				return nil, fmt.Errorf("invalid EFI_SIGNATURE_DATA size %d for %d bytes at offset %d", sigSize, entriesLen, off)
			}
			if bytes.Equal(sigType, efiCertX509GUID[:]) {
				for pos := dataStart; pos < dataEnd; pos += sigSize {
					cert := body[pos+16 : pos+sigSize]
					certs = append(certs, cert)
				}
			}
		}

		off += listSize
	}

	return certs, nil
}

// certInSignatureDB checks whether der is enrolled as an X.509 certificate in
// the named firmware signature database variable.
func certInSignatureDB(c *Config, name, guid string, der []byte) (bool, error) {
	if len(der) == 0 {
		return false, errors.New("empty DER certificate")
	}
	path := filepath.Join(c.EFIVarsDir, name+"-"+guid)
	raw, err := readSystemFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	certs, err := parseESLCerts(raw)
	if err != nil {
		return false, err
	}
	for _, cert := range certs {
		if bytes.Equal(cert, der) {
			return true, nil
		}
	}
	return false, nil
}

// caInDB checks whether caDER is enrolled as an X.509 certificate in firmware db.
func caInDB(c *Config, caDER []byte) (bool, error) {
	if len(caDER) == 0 {
		return false, errors.New("empty CA DER certificate")
	}
	return certInSignatureDB(c, "db", efiSecDBGUID, caDER)
}
