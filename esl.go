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

// caInDB checks whether caDER is enrolled as an X.509 certificate in firmware db.
func caInDB(c *Config, caDER []byte) (bool, error) {
	if len(caDER) == 0 {
		return false, errors.New("empty CA DER certificate")
	}
	dbPath := filepath.Join(c.EFIVarsDir, "db-"+efiSecDBGUID)
	raw, err := readSystemFile(dbPath)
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
		if bytes.Equal(cert, caDER) {
			return true, nil
		}
	}
	return false, nil
}
