package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func FuzzParseESLCerts(f *testing.F) {
	// Empty database with 4-byte UEFI variable attribute prefix.
	f.Add([]byte{0x27, 0x00, 0x00, 0x00})
	// Short/truncated inputs.
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x02})
	f.Add(make([]byte, 32))

	// Valid single X.509 ESL entry.
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x27))
	cert := []byte{0x30, 0x82, 0x01, 0x00, 0xaa, 0xbb}
	sigSize := uint32(16 + len(cert))
	listSize := uint32(28) + sigSize
	buf.Write(efiCertX509GUID[:])
	_ = binary.Write(&buf, binary.LittleEndian, listSize)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, sigSize)
	buf.Write(make([]byte, 16))
	buf.Write(cert)
	f.Add(buf.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		certs, err := parseESLCerts(data)
		if err != nil {
			return
		}
		for _, c := range certs {
			if len(c) == 0 {
				t.Fatalf("parseESLCerts returned empty certificate")
			}
		}
	})
}

func FuzzParseTPM2PCR7DBAuthorities(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add(make([]byte, 32))

	// Valid Spec ID Event03 header + one PCR 7 EV_EFI_VARIABLE_AUTHORITY for db.
	var spec bytes.Buffer
	spec.WriteString(tcgSpecIDEvent03Signature)
	_ = binary.Write(&spec, binary.LittleEndian, uint32(0))
	spec.Write([]byte{0, 2, 106, 2})
	_ = binary.Write(&spec, binary.LittleEndian, uint32(1))
	_ = binary.Write(&spec, binary.LittleEndian, uint16(11))
	_ = binary.Write(&spec, binary.LittleEndian, uint16(32))
	spec.WriteByte(0)

	var log bytes.Buffer
	_ = binary.Write(&log, binary.LittleEndian, uint32(0))
	_ = binary.Write(&log, binary.LittleEndian, uint32(evNoAction))
	log.Write(make([]byte, 20))
	_ = binary.Write(&log, binary.LittleEndian, uint32(spec.Len()))
	log.Write(spec.Bytes())
	f.Add(log.Bytes())

	var ev bytes.Buffer
	ev.Write(efiSecDBGUIDWire[:])
	_ = binary.Write(&ev, binary.LittleEndian, uint64(2))
	_ = binary.Write(&ev, binary.LittleEndian, uint64(20))
	ev.Write(uefiDBNameUTF16LE)
	ev.Write(make([]byte, 16))
	ev.Write([]byte{0x30, 0x82, 0x01, 0x00})

	_ = binary.Write(&log, binary.LittleEndian, uint32(pcrSecureBoot))
	_ = binary.Write(&log, binary.LittleEndian, uint32(evEFIVariableAuthority))
	_ = binary.Write(&log, binary.LittleEndian, uint32(1))
	sum256 := sha256.Sum256(ev.Bytes())
	_ = binary.Write(&log, binary.LittleEndian, uint16(tpmAlgSHA256))
	log.Write(sum256[:])
	_ = binary.Write(&log, binary.LittleEndian, uint32(ev.Len()))
	log.Write(ev.Bytes())
	f.Add(log.Bytes())

	// Valid legacy TCG 1.2 SHA-1 event log with one PCR 7 EV_EFI_VARIABLE_AUTHORITY for db.
	var legacy bytes.Buffer
	sum1 := sha1.Sum(ev.Bytes())
	_ = binary.Write(&legacy, binary.LittleEndian, uint32(pcrSecureBoot))
	_ = binary.Write(&legacy, binary.LittleEndian, uint32(evEFIVariableAuthority))
	legacy.Write(sum1[:])
	_ = binary.Write(&legacy, binary.LittleEndian, uint32(ev.Len()))
	legacy.Write(ev.Bytes())
	f.Add(legacy.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		certs, err := parseTPM2PCR7DBAuthorities(data)
		if err != nil {
			return
		}
		for _, c := range certs {
			if len(c) == 0 {
				t.Fatalf("parseTPM2PCR7DBAuthorities returned empty certificate")
			}
		}
		_, _ = evaluatePCR7Authorities(certs, nil, nil)
		if len(certs) > 0 {
			_, _ = evaluatePCR7Authorities(certs, certs[0], nil)
		}
	})
}
