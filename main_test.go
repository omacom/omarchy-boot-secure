package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

type testCert struct {
	der    []byte
	pem    []byte
	sha256 string
}

func makeTestCert(t *testing.T, cn string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return testCert{
		der:    der,
		pem:    pemBytes,
		sha256: hex.EncodeToString(sum[:]),
	}
}

func buildESLVar(entries ...struct {
	sigType [16]byte
	owner   [16]byte
	data    []byte
}) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x27))
	for _, e := range entries {
		sigSize := uint32(16 + len(e.data))
		listSize := uint32(28) + sigSize
		buf.Write(e.sigType[:])
		_ = binary.Write(&buf, binary.LittleEndian, listSize)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
		_ = binary.Write(&buf, binary.LittleEndian, sigSize)
		buf.Write(e.owner[:])
		buf.Write(e.data)
	}
	return buf.Bytes()
}

func buildX509ESLVar(certs ...[]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0x27))
	for _, cert := range certs {
		sigSize := uint32(16 + len(cert))
		listSize := uint32(28) + sigSize
		buf.Write(efiCertX509GUID[:])
		_ = binary.Write(&buf, binary.LittleEndian, listSize)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
		_ = binary.Write(&buf, binary.LittleEndian, sigSize)
		buf.Write(make([]byte, 16))
		buf.Write(cert)
	}
	return buf.Bytes()
}

func writeEFIVarByte(t *testing.T, dir, name string, val byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte{0x06, 0x00, 0x00, 0x00, val}
	if err := os.WriteFile(filepath.Join(dir, name+"-"+efiGlobalGUID), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatal(err)
	}
}

type testHarness struct {
	t                *testing.T
	root             string
	cfg              *Config
	ca               testCert
	stdout           *bytes.Buffer
	stderr           *bytes.Buffer
	cmdLog           []string
	missingBin       map[string]bool
	backend          string
	t2Present        bool
	dkmsOut          string
	dkmsErr          error
	pacmanOut        string
	syncErrs         map[string]error
	enrollErr        error
	onEnroll         func()
	enrollLeaveSM1   bool
	enrollDeferSM    bool
	removeFileErr    error
	sbverifyListErr  error
	sbctlConfJSON    string
	sbctlConfErr     error
	bootPartOut      string
	bootPartErr      error
	auditExportBadDB bool
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	root := t.TempDir()
	ca := makeTestCert(t, "Omarchy Test Root CA")

	h := &testHarness{
		t:          t,
		root:       root,
		ca:         ca,
		stdout:     &bytes.Buffer{},
		stderr:     &bytes.Buffer{},
		missingBin: make(map[string]bool),
		backend:    "systemd-boot",
		syncErrs:   make(map[string]error),
	}

	c := &Config{
		StoreDir:         filepath.Join(root, "store"),
		ESPDir:           filepath.Join(root, "esp"),
		ModulesDir:       filepath.Join(root, "modules"),
		SysDir:           filepath.Join(root, "sys"),
		DevDir:           filepath.Join(root, "dev"),
		EFIVarsDir:       filepath.Join(root, "sys", "firmware", "efi", "efivars"),
		MachineIDFile:    filepath.Join(root, "etc", "machine-id"),
		ProcCmdline:      filepath.Join(root, "proc", "cmdline"),
		ProcKexec:        filepath.Join(root, "proc", "kexec_load_disabled"),
		ProcTainted:      filepath.Join(root, "proc", "tainted"),
		ProcBootID:       filepath.Join(root, "proc", "boot_id"),
		Arch:             ArchX86_64,
		CADER:            filepath.Join(root, "ca", "omarchy-secure-boot-ca.der"),
		CAPEM:            filepath.Join(root, "ca", "omarchy-secure-boot-ca.pem"),
		ExpectedCASHA256: ca.sha256,
		SignedLoader:     filepath.Join(root, "usr", "systemd-bootx64.efi.signed"),
		SBCTLKeysDir:     filepath.Join(root, "sbctl", "keys"),
		SBCTLConf:        filepath.Join(root, "etc", "sbctl", "sbctl.conf"),
		SBCTLFilesJSON:   filepath.Join(root, "sbctl", "files.json"),
		SBCTLLegacyDir:   filepath.Join(root, "usr", "share", "secureboot"),
		InitcpioPostDir:  filepath.Join(root, "etc", "initcpio", "post"),
		UsrSBCTLPost:     filepath.Join(root, "usr", "initcpio", "post", "sbctl"),
		DKMSDir:          filepath.Join(root, "var", "lib", "dkms"),
		Stdin:            strings.NewReader(""),
		Stdout:           h.stdout,
		Stderr:           h.stderr,
		Euid:             func() int { return 0 },
		KernelRelease:    func() string { return "7.3.6-6-omarchy" },
		Now:              func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
		LookPath:         h.lookPath,
		RunCmd:           h.runCmd,
		RunCmdInDir:      h.runCmdInDir,
	}
	h.cfg = c

	// Base valid UEFI machine state (Setup Mode with dbDefault present).
	writeFile(t, c.CADER, ca.der, 0o644)
	writeFile(t, c.CAPEM, ca.pem, 0o644)
	writeFile(t, c.MachineIDFile, []byte("0123456789abcdef0123456789abcdef\n"), 0o644)
	writeFile(t, filepath.Join(c.StoreDir, "state"), []byte("backend=systemd-boot\nphase=active\nsigning=off\npreferred=linux-omarchy\n"), 0o644)
	writeFile(t, filepath.Join(c.StoreDir, "images", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\n"), 0o644)
	if err := os.MkdirAll(filepath.Join(c.StoreDir, "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(c.StoreDir, "images", "live"), filepath.Join(c.StoreDir, "current", "linux-omarchy")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, c.SignedLoader, []byte("SIGNED-BY-OMARCHY-CA loader\n"), 0o644)
	writeFile(t, filepath.Join(c.ModulesDir, "7.3.6-6-omarchy", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\n"), 0o644)
	writeFile(t, filepath.Join(c.ModulesDir, "7.3.6-6-omarchy", "pkgbase"), []byte("linux-omarchy\n"), 0o644)

	// Hardware: UEFI, TPM 2.0, IOMMU, DMI
	writeEFIVarByte(t, c.EFIVarsDir, "SecureBoot", 0)
	writeEFIVarByte(t, c.EFIVarsDir, "SetupMode", 1)
	writeFile(t, filepath.Join(c.EFIVarsDir, "dbDefault-"+efiGlobalGUID), []byte{6, 0, 0, 0, 1}, 0o644)
	writeFile(t, filepath.Join(c.EFIVarsDir, "PK-"+efiGlobalGUID), []byte{6, 0, 0, 0, 1, 2, 3}, 0o644)
	writeFile(t, filepath.Join(c.EFIVarsDir, "KEK-"+efiGlobalGUID), []byte{6, 0, 0, 0, 4, 5, 6}, 0o644)
	writeFile(t, filepath.Join(c.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(makeTestCert(t, "Other CA").der), 0o644)
	writeFile(t, filepath.Join(c.EFIVarsDir, "dbx-"+efiSecDBGUID), []byte{6, 0, 0, 0, 7, 8, 9}, 0o644)

	writeFile(t, filepath.Join(c.DevDir, "tpmrm0"), []byte{}, 0o600)
	writeFile(t, filepath.Join(c.SysDir, "class", "tpm", "tpm0", "tpm_version_major"), []byte("2\n"), 0o644)
	if err := os.MkdirAll(filepath.Join(c.SysDir, "class", "tpm", "tpm0", "pcr-sha256"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(c.SysDir, "kernel", "iommu_groups", "0", "type"), []byte("DMA-FQ\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("DMA\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("Dell Inc.\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "class", "dmi", "id", "board_vendor"), []byte("Dell Inc.\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "class", "dmi", "id", "product_name"), []byte("XPS 16 9640\n"), 0o644)

	// Kernel runtime state for status checks
	writeFile(t, filepath.Join(c.SysDir, "kernel", "security", "tpm0", "binary_bios_measurements"), buildDBAuthorityEventLog(t, ca.der), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "kernel", "security", "lockdown"), []byte("none [integrity] confidentiality\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "kernel", "security", "lsm"), []byte("landlock,lockdown,yama,integrity,bpf\n"), 0o644)
	writeFile(t, filepath.Join(c.SysDir, "kernel", "btf", "vmlinux"), []byte("btf-data"), 0o644)
	writeFile(t, c.ProcCmdline, []byte("root=UUID=1 rw lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
	writeFile(t, c.ProcKexec, []byte("1\n"), 0o644)
	writeFile(t, c.ProcTainted, []byte("4096\n"), 0o644) // TAINT_OOT_MODULE allowed
	writeFile(t, c.ProcBootID, []byte("11111111-1111-1111-1111-111111111111\n"), 0o644)

	// ESP files (including Type 1 entry + initramfs)
	writeFile(t, filepath.Join(c.ESPDir, "EFI", "systemd", "systemd-bootx64.efi"), []byte("SIGNED-BY-OMARCHY-CA loader\n"), 0o644)
	writeFile(t, filepath.Join(c.ESPDir, "omarchy-01234567", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\n"), 0o644)
	writeFile(t, filepath.Join(c.ESPDir, "omarchy-01234567", "live", "initramfs.img"), []byte("initramfs\n"), 0o644)
	writeFile(t, filepath.Join(c.ESPDir, "loader", "entries", "omarchy-01234567-live.conf"), []byte("title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 rw lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n"), 0o644)

	return h
}

func (h *testHarness) lookPath(file string) (string, error) {
	if h.missingBin[file] {
		return "", exec.ErrNotFound
	}
	return "/usr/bin/" + file, nil
}

func (h *testHarness) mockSBCTLKeysDir() string {
	keysDir, _, err := resolveSBCTLPaths(h.cfg)
	if err != nil {
		return h.cfg.SBCTLKeysDir
	}
	return keysDir
}

func (h *testHarness) runCmdInDir(dir, name string, args ...string) ([]byte, []byte, error) {
	h.cmdLog = append(h.cmdLog, "dir="+dir+" "+name+" "+strings.Join(args, " "))
	if name == "sbctl" && len(args) > 0 && args[0] == "enroll-keys" && slices.Contains(args, "--export") {
		staged, err := os.ReadFile(filepath.Join(h.mockSBCTLKeysDir(), "custom", "db", "omarchy-secure-boot-ca.der"))
		if err != nil {
			return nil, []byte("no staged ca"), err
		}
		esl := buildX509ESLVar(staged)[4:]
		dbESL := esl
		if h.auditExportBadDB {
			dbESL = buildX509ESLVar(makeTestCert(h.t, "Other CA").der)[4:]
		}
		writeFile(h.t, filepath.Join(dir, "db.auth"), dbESL, 0o644)
		writeFile(h.t, filepath.Join(dir, "KEK.auth"), esl, 0o644)
		writeFile(h.t, filepath.Join(dir, "PK.auth"), esl, 0o644)
		return nil, nil, nil
	}
	return h.runCmd(name, args...)
}

func (h *testHarness) runCmd(name string, args ...string) ([]byte, []byte, error) {
	h.cmdLog = append(h.cmdLog, name+" "+strings.Join(args, " "))
	switch name {
	case "omarchy-boot-backend":
		return []byte(h.backend + "\n"), nil, nil
	case "omarchy-boot-partitions":
		if h.missingBin[name] {
			return nil, nil, exec.ErrNotFound
		}
		if h.bootPartErr != nil {
			return nil, []byte(h.bootPartErr.Error()), h.bootPartErr
		}
		if h.bootPartOut != "" {
			return []byte(h.bootPartOut), nil, nil
		}
		esp := filepath.Join(h.root, "esp")
		return []byte(esp + "\t" + esp + "\n"), nil, nil
	case "omarchy-pkg-present":
		if len(args) > 0 && args[0] == "linux-t2" && h.t2Present {
			return nil, nil, nil
		}
		return nil, nil, errors.New("not installed")
	case "dkms":
		if h.dkmsErr != nil {
			return nil, []byte(h.dkmsErr.Error()), h.dkmsErr
		}
		return []byte(h.dkmsOut), nil, nil
	case "pacman":
		return []byte(h.pacmanOut), nil, nil
	case "sbverify":
		if len(args) == 2 && args[0] == "--list" {
			if h.sbverifyListErr != nil {
				return nil, []byte(h.sbverifyListErr.Error()), h.sbverifyListErr
			}
			data, err := os.ReadFile(args[1])
			if err != nil {
				return nil, []byte("not found"), err
			}
			var out strings.Builder
			if bytes.Contains(data, []byte("SIGNED-BY-OMARCHY-CA")) {
				out.WriteString("signature 1\n")
			}
			if bytes.Contains(data, []byte("RESIGNED-BY-SBCTL")) {
				out.WriteString("signature 2\n")
			}
			return []byte(out.String()), nil, nil
		}
		if len(args) == 3 && args[0] == "--cert" {
			data, err := os.ReadFile(args[2])
			if err != nil {
				return nil, []byte("not found"), err
			}
			if bytes.Contains(data, []byte("SIGNED-BY-OMARCHY-CA")) {
				return []byte("Signature verification OK\n"), nil, nil
			}
			return nil, []byte("Signature verification failed\n"), errors.New("verify failed")
		}
		return nil, nil, errors.New("bad sbverify args")
	case "omarchy-boot-sync":
		sub := ""
		if len(args) > 0 {
			sub = args[0]
		}
		if err := h.syncErrs[sub]; err != nil {
			return nil, []byte(err.Error()), err
		}
		switch sub {
		case "preferred":
			return []byte("linux-omarchy\n"), nil, nil
		case "secure-enable":
			writeFile(h.t, filepath.Join(h.cfg.StoreDir, "state"),
				[]byte("backend=systemd-boot\nphase=active\nsigning=off\npreferred=linux-omarchy\nsecure_boot=enabled\n"), 0o644)
			return nil, nil, nil
		case "secure-disable":
			writeFile(h.t, filepath.Join(h.cfg.StoreDir, "state"),
				[]byte("backend=systemd-boot\nphase=active\nsigning=off\npreferred=linux-omarchy\nsecure_boot=off\n"), 0o644)
			return nil, nil, nil
		default:
			return nil, nil, nil
		}
	case "sbctl":
		if len(args) == 0 {
			return nil, nil, errors.New("no sbctl subcmd")
		}
		if slices.Contains(args, "--print-config") {
			if h.sbctlConfErr != nil {
				return nil, []byte(h.sbctlConfErr.Error()), h.sbctlConfErr
			}
			return []byte(h.sbctlConfJSON), nil, nil
		}
		switch args[0] {
		case "create-keys":
			for _, pair := range [][2]string{{"PK", "pk"}, {"KEK", "kek"}, {"db", "db"}} {
				keyPath := filepath.Join(h.mockSBCTLKeysDir(), pair[0], pair[0]+".key")
				if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
					writeFile(h.t, keyPath, []byte(pair[1]), 0o600)
				}
			}
			return nil, nil, nil
		case "enroll-keys":
			if h.onEnroll != nil {
				h.onEnroll()
			}
			if h.enrollErr != nil {
				return nil, []byte(h.enrollErr.Error()), h.enrollErr
			}
			staged, err := os.ReadFile(filepath.Join(h.mockSBCTLKeysDir(), "custom", "db", "omarchy-secure-boot-ca.der"))
			if err != nil {
				return nil, []byte("no staged ca"), err
			}
			dbPath := filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID)
			var existing [][]byte
			if raw, err := readSystemFile(dbPath); err == nil {
				if certs, err := parseESLCerts(raw); err == nil {
					existing = certs
				}
			}
			existing = append(existing, staged)
			writeFile(h.t, dbPath, buildX509ESLVar(existing...), 0o644)
			if h.enrollDeferSM {
				writeFile(h.t, filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID), buildX509ESLVar(staged), 0o644)
			} else if !h.enrollLeaveSM1 {
				writeEFIVarByte(h.t, h.cfg.EFIVarsDir, "SetupMode", 0)
			}
			return nil, nil, nil
		case "remove-file":
			if h.removeFileErr != nil {
				return nil, []byte(h.removeFileErr.Error()), h.removeFileErr
			}
			if len(args) == 2 {
				_, filesJSON, _ := resolveSBCTLPaths(h.cfg)
				if data, err := os.ReadFile(filesJSON); err == nil {
					var m map[string]sbctlFileEntry
					if json.Unmarshal(data, &m) == nil {
						delete(m, args[1])
						out, _ := json.Marshal(m)
						writeFile(h.t, filesJSON, out, 0o644)
					}
				}
			}
			return nil, nil, nil
		}
	}
	return nil, nil, nil
}

func TestVersionAndUsage(t *testing.T) {
	h := newTestHarness(t)
	if rc := run([]string{"--version"}, h.cfg); rc != 0 {
		t.Fatalf("--version rc=%d, want 0", rc)
	}
	if !strings.Contains(h.stdout.String(), "omarchy-boot-secure ") {
		t.Fatalf("unexpected version output: %q", h.stdout.String())
	}

	for _, args := range [][]string{nil, {"bogus"}, {"enable", "--bogus"}, {"disable", "--bogus"}, {"guard-sbctl", "extra"}, {"status", "extra"}, {"--check", "extra"}, {"--check-hardware", "extra"}} {
		h.stderr.Reset()
		if rc := run(args, h.cfg); rc != 2 {
			t.Fatalf("args=%v rc=%d, want 2", args, rc)
		}
	}
}

func TestVerifyCA(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		h := newTestHarness(t)
		der, sum, err := verifyCA(h.cfg)
		if err != nil {
			t.Fatalf("verifyCA failed: %v", err)
		}
		if sum != h.ca.sha256 || !bytes.Equal(der, h.ca.der) {
			t.Fatalf("unexpected CA result")
		}
	})

	t.Run("der_mismatch", func(t *testing.T) {
		h := newTestHarness(t)
		other := makeTestCert(t, "Wrong CA")
		writeFile(t, h.cfg.CADER, other.der, 0o644)
		if _, _, err := verifyCA(h.cfg); err == nil || !strings.Contains(err.Error(), "DER SHA-256 mismatch") {
			t.Fatalf("want DER mismatch error, got %v", err)
		}
	})

	t.Run("pem_mismatch", func(t *testing.T) {
		h := newTestHarness(t)
		other := makeTestCert(t, "Wrong PEM CA")
		writeFile(t, h.cfg.CAPEM, other.pem, 0o644)
		if _, _, err := verifyCA(h.cfg); err == nil || !strings.Contains(err.Error(), "PEM SHA-256 mismatch") {
			t.Fatalf("want PEM mismatch error, got %v", err)
		}
	})

	t.Run("pem_contains_private_key", func(t *testing.T) {
		h := newTestHarness(t)
		bad := append(append([]byte{}, h.ca.pem...), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...)
		writeFile(t, h.cfg.CAPEM, bad, 0o644)
		if _, _, err := verifyCA(h.cfg); err == nil || !strings.Contains(err.Error(), "private key") {
			t.Fatalf("want private key error, got %v", err)
		}
	})

	t.Run("default_pinned_fingerprint_rejects_test_ca", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.ExpectedCASHA256 = ""
		if _, _, err := verifyCA(h.cfg); err == nil || !strings.Contains(err.Error(), PinnedCASHA256) {
			t.Fatalf("want pinned SHA-256 mismatch, got %v", err)
		}
	})

	t.Run("rejects_uppercase_or_padded_sha", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.ExpectedCASHA256 = strings.ToUpper(h.ca.sha256)
		if _, _, err := verifyCA(h.cfg); err == nil {
			t.Fatalf("want error on uppercase SHA-256")
		}
		h.cfg.ExpectedCASHA256 = " " + h.ca.sha256 + " "
		if _, _, err := verifyCA(h.cfg); err == nil {
			t.Fatalf("want error on padded SHA-256")
		}
	})
}

func TestParseESLCerts(t *testing.T) {
	c1 := makeTestCert(t, "Cert 1")
	c2 := makeTestCert(t, "Cert 2")
	var sha256GUID [16]byte
	sha256GUID[0] = 0x26

	raw := buildESLVar(
		struct {
			sigType [16]byte
			owner   [16]byte
			data    []byte
		}{sigType: sha256GUID, data: make([]byte, 32)},
		struct {
			sigType [16]byte
			owner   [16]byte
			data    []byte
		}{sigType: efiCertX509GUID, data: c1.der},
		struct {
			sigType [16]byte
			owner   [16]byte
			data    []byte
		}{sigType: efiCertX509GUID, data: c2.der},
	)

	certs, err := parseESLCerts(raw)
	if err != nil {
		t.Fatalf("parseESLCerts: %v", err)
	}
	if len(certs) != 2 || !bytes.Equal(certs[0], c1.der) || !bytes.Equal(certs[1], c2.der) {
		t.Fatalf("got %d certs, want 2 exact matches", len(certs))
	}

	// UEFI 2.11 32.4.1: EFI_CERT_X509_GUID SignatureHeaderSize shall always be 0.
	var nonZeroHdr bytes.Buffer
	_ = binary.Write(&nonZeroHdr, binary.LittleEndian, uint32(0x27))
	x509SigSize := uint32(16 + len(c1.der))
	_ = binary.Write(&nonZeroHdr, binary.LittleEndian, efiCertX509GUID)
	_ = binary.Write(&nonZeroHdr, binary.LittleEndian, uint32(28+4)+x509SigSize)
	_ = binary.Write(&nonZeroHdr, binary.LittleEndian, uint32(4))
	_ = binary.Write(&nonZeroHdr, binary.LittleEndian, x509SigSize)
	nonZeroHdr.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	nonZeroHdr.Write(make([]byte, 16))
	nonZeroHdr.Write(c1.der)

	for _, bad := range [][]byte{
		{1, 2},
		make([]byte, 20),
		raw[:len(raw)-5],
		nonZeroHdr.Bytes(),
	} {
		if _, err := parseESLCerts(bad); err == nil {
			t.Fatalf("expected error on malformed ESL (len=%d)", len(bad))
		}
	}
}

func TestPreflightChecks(t *testing.T) {
	t.Run("passing_machine", func(t *testing.T) {
		h := newTestHarness(t)
		if rc := run([]string{"--check"}, h.cfg); rc != 0 {
			t.Fatalf("--check failed: %s", h.stderr.String())
		}
	})

	t.Run("missing_sbverify_reports_sbsigntools_not_unsigned", func(t *testing.T) {
		h := newTestHarness(t)
		h.missingBin["sbverify"] = true
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when sbverify missing")
		}
		errOut := h.stderr.String()
		if !strings.Contains(errOut, "sbsigntools is required (sbverify not found)") {
			t.Fatalf("stderr missing sbsigntools message: %q", errOut)
		}
		if strings.Contains(errOut, "not signed") {
			t.Fatalf("missing sbverify must not falsely report unsigned kernel/loader: %q", errOut)
		}
		if !strings.Contains(errOut, "\nInstall or reinstall missing packages with: sudo pacman -S sbsigntools\n") {
			t.Fatalf("stderr missing exact sbsigntools pacman hint: %q", errOut)
		}
	})

	t.Run("sbverify_list_error_fails_closed", func(t *testing.T) {
		h := newTestHarness(t)
		h.sbverifyListErr = errors.New("sbverify crashed")
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when sbverify --list fails")
		}
		if !strings.Contains(h.stderr.String(), "sbverify --list") {
			t.Fatalf("expected sbverify --list error, got %q", h.stderr.String())
		}
	})

	cases := []struct {
		name   string
		mutate func(*testHarness)
		want   string
	}{
		{"wrong_arch", func(h *testHarness) { h.cfg.Arch = "riscv64" }, "x86_64 and aarch64 only"},
		{"bios_mode", func(h *testHarness) { _ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "firmware", "efi")) }, "BIOS mode"},
		{"limine_backend", func(h *testHarness) { h.backend = "limine" }, "Setup > Security > Secure Boot"},
		{"phase_staged", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=staged\n"), 0o644)
		}, "phase=staged"},
		{"restore_pending", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.StoreDir, "restore", "journal"), []byte("STATE=pending\n"), 0o644)
		}, "snapshot restore is pending"},
		{"apple_mac", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("Apple Inc.\n"), 0o644)
		}, "Intel and T2 Macs"},
		{"t2_pkg", func(h *testHarness) { h.t2Present = true }, "Intel and T2 Macs"},
		{"zbook_ultra", func(h *testHarness) {
			h.cfg.KernelRelease = func() string { return "7.3.10-5-omarchy" }
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("HP\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "product_name"), []byte("HP ZBook Ultra G3a 16 inch Mobile Workstation PC\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "board_name"), []byte("8F6D\n"), 0o644)
		}, "needs linux-omarchy 7.3.10-6 or newer"},
		{"zbook_ultra_other_board", func(h *testHarness) {
			h.cfg.KernelRelease = func() string { return "7.3.10-6-omarchy" }
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("HP\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "product_name"), []byte("HP ZBook Ultra G3a 16 inch Mobile Workstation PC\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "board_name"), []byte("8F6E\n"), 0o644)
		}, "requires IOMMU passthrough"},
		{"steam_deck_jupiter", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("Valve\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "product_name"), []byte("Jupiter\n"), 0o644)
		}, "Steam Deck"},
		{"steam_deck_galileo", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("Valve\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "product_name"), []byte("Galileo\n"), 0o644)
		}, "Steam Deck"},
		{"no_tpm", func(h *testHarness) { _ = os.Remove(filepath.Join(h.cfg.DevDir, "tpmrm0")) }, "No TPM 2.0"},
		{"tpm_missing_pcr_bank", func(h *testHarness) {
			_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha256"))
		}, "no active SHA-256 or SHA-1 PCR bank"},
		{"tpm_sha1_file_not_dir", func(h *testHarness) {
			_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha256"))
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha1"), []byte{}, 0o644)
		}, "no active SHA-256 or SHA-1 PCR bank"},
		{"no_iommu", func(h *testHarness) { _ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")) }, "IOMMU"},
		{"missing_efibootmgr", func(h *testHarness) { h.missingBin["efibootmgr"] = true }, "\nInstall or reinstall missing packages with: sudo pacman -S efibootmgr\n"},
		{"kernel_extra_sig", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
		}, "extra signature"},
		{"loader_extra_sig", func(h *testHarness) {
			writeFile(t, h.cfg.SignedLoader, []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
		}, "reinstall systemd-boot-omarchy-signed"},
		{"missing_sbctl_pkg_hint", func(h *testHarness) {
			h.missingBin["sbctl"] = true
		}, "\nInstall or reinstall missing packages with: sudo pacman -S sbctl\n"},
		{"missing_loader_pkg_hint", func(h *testHarness) {
			if err := os.Remove(h.cfg.SignedLoader); err != nil {
				t.Fatal(err)
			}
		}, "\nInstall or reinstall missing packages with: sudo pacman -S systemd-boot-omarchy-signed\n"},
		{"dkms_status_module", func(h *testHarness) {
			h.dkmsOut = "v4l2loopback/0.13.2, 7.3.6-6-omarchy, x86_64: installed\n"
		}, "v4l2loopback/0.13.2"},
		{"dkms_dir_module", func(h *testHarness) {
			if err := os.MkdirAll(filepath.Join(h.cfg.DKMSDir, "nvidia-open", "570.124"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "nvidia-open/570.124"},
		{"dkms_pacman_pkg", func(h *testHarness) {
			h.pacmanOut = "linux-omarchy\nrazer-dkms\n"
		}, "razer-dkms"},
		{"dkms_status_error", func(h *testHarness) {
			h.dkmsErr = errors.New("dkms broken")
		}, "could not inspect DKMS status"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			tc.mutate(h)
			if rc := run([]string{"--check"}, h.cfg); rc == 0 {
				t.Fatalf("expected --check failure for %s", tc.name)
			}
			if !strings.Contains(h.stderr.String(), tc.want) {
				t.Fatalf("stderr %q does not contain %q", h.stderr.String(), tc.want)
			}
		})
	}

	t.Run("tpm_sha1_only_bank_passes", func(t *testing.T) {
		h := newTestHarness(t)
		tpmDir := filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0")
		if err := os.Rename(filepath.Join(tpmDir, "pcr-sha256"), filepath.Join(tpmDir, "pcr-sha1")); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"--check"}, h.cfg); rc != 0 {
			t.Fatalf("expected --check pass with SHA-1-only TPM 2.0 PCR bank, rc=%d stderr=%s", rc, h.stderr.String())
		}
	})
}

func TestDKMSIgnoresOriginalModuleBackupDir(t *testing.T) {
	t.Run("only_original_module_passes", func(t *testing.T) {
		h := newTestHarness(t)
		if err := os.MkdirAll(filepath.Join(h.cfg.DKMSDir, "ipu7-drivers", "original_module"), 0o755); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"--check"}, h.cfg); rc != 0 {
			t.Fatalf("expected --check pass with only original_module dir, rc=%d stderr=%s", rc, h.stderr.String())
		}
	})

	t.Run("real_version_still_blocked_without_original_module", func(t *testing.T) {
		h := newTestHarness(t)
		for _, sub := range []string{"original_module", "r123"} {
			if err := os.MkdirAll(filepath.Join(h.cfg.DKMSDir, "ipu7-drivers", sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure for real DKMS version")
		}
		got := h.stderr.String()
		if !strings.Contains(got, "ipu7-drivers/r123") {
			t.Fatalf("stderr %q missing real version ipu7-drivers/r123", got)
		}
		if strings.Contains(got, "original_module") {
			t.Fatalf("stderr %q unexpectedly includes original_module", got)
		}
	})
}

func TestPreflightPackageHintBoundaries(t *testing.T) {
	t.Run("missing_omarchy_boot_sync_has_no_pacman_hint", func(t *testing.T) {
		h := newTestHarness(t)
		h.missingBin["omarchy-boot-sync"] = true
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when omarchy-boot-sync is missing")
		}
		if strings.Contains(h.stderr.String(), "sudo pacman -S") {
			t.Fatalf("stderr %q unexpectedly printed pacman hint for omarchy-boot-sync", h.stderr.String())
		}
	})

	t.Run("loader_extra_sig_reports_extra_and_package", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.SignedLoader, []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure for extra loader signature")
		}
		got := h.stderr.String()
		for _, want := range []string{"extra signature", "reinstall systemd-boot-omarchy-signed"} {
			if !strings.Contains(got, want) {
				t.Fatalf("stderr %q missing %q", got, want)
			}
		}
	})
}

func TestRootRequirement(t *testing.T) {
	for _, args := range [][]string{{"enable", "--yes"}, {"disable", "--yes"}, {"guard-sbctl"}} {
		h := newTestHarness(t)
		h.cfg.Euid = func() int { return 1000 }
		if rc := run(args, h.cfg); rc != 1 {
			t.Fatalf("args=%v non-root rc=%d, want 1", args, rc)
		}
		if !strings.Contains(h.stderr.String(), "must be run as root") {
			t.Fatalf("unexpected stderr: %q", h.stderr.String())
		}
	}
}

func TestEnableFreshSetupModeAndBackup(t *testing.T) {
	h := newTestHarness(t)
	// Decoy variable sharing db- prefix under a non-UEFI GUID must not be backed up.
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-00000000-0000-0000-0000-000000000000"), []byte{6, 0, 0, 0, 1}, 0o644)
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable failed (rc=%d): %s", rc, h.stderr.String())
	}

	entries, err := os.ReadDir(filepath.Join(h.cfg.StoreDir, "efivars-backup"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 backup dir, got %v (err=%v)", entries, err)
	}
	bdir := filepath.Join(h.cfg.StoreDir, "efivars-backup", entries[0].Name())
	info, _ := os.Stat(bdir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir perm=%o, want 700", info.Mode().Perm())
	}
	backed, _ := os.ReadDir(bdir)
	if len(backed) != 4 {
		t.Fatalf("expected 4 backed up efivars, got %d", len(backed))
	}
	for _, f := range backed {
		fi, _ := f.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup file %s perm=%o, want 600", f.Name(), fi.Mode().Perm())
		}
	}

	// Verify Setup Mode order: secure-check -> secure-enable -> create-keys -> enroll-keys
	// (signed entries published before PK enrollment, no legacy secure-stage).
	if slices.Contains(h.cmdLog, "omarchy-boot-sync secure-stage") {
		t.Fatalf("must not call secure-stage before enrolling CA: %v", h.cmdLog)
	}
	checkIdx := slices.Index(h.cmdLog, "omarchy-boot-sync secure-check")
	createIdx := slices.Index(h.cmdLog, "sbctl create-keys")
	enrollIdx := slices.Index(h.cmdLog, "sbctl enroll-keys --microsoft --custom --ignore-immutable --firmware-builtin")
	enableIdx := slices.Index(h.cmdLog, "omarchy-boot-sync secure-enable")
	if checkIdx < 0 || createIdx < 0 || enrollIdx < 0 || enableIdx < 0 {
		t.Fatalf("missing expected commands in log: %v", h.cmdLog)
	}
	if checkIdx >= enableIdx || enableIdx >= createIdx || createIdx >= enrollIdx {
		t.Fatalf("Setup Mode must publish signed entries before enrolling PK: %v", h.cmdLog)
	}

	inDB, err := caInDB(h.cfg, h.ca.der)
	if err != nil || !inDB {
		t.Fatalf("expected CA enrolled in db, got inDB=%v err=%v", inDB, err)
	}
}

func TestEnableRetriesPartialEnrollmentInSetupMode(t *testing.T) {
	// CA is already in db from an interrupted previous run, but SetupMode is still 1.
	h := newTestHarness(t)
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 1)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("retry of partial enrollment failed: %s", h.stderr.String())
	}
	if !slices.Contains(h.cmdLog, "sbctl enroll-keys --microsoft --custom --ignore-immutable --firmware-builtin") {
		t.Fatalf("must finish enrollment when SetupMode=1 even if CA already in db: %v", h.cmdLog)
	}

	// If enroll-keys leaves SetupMode=1, enable must fail closed.
	h2 := newTestHarness(t)
	h2.enrollLeaveSM1 = true
	if rc := run([]string{"enable", "--yes"}, h2.cfg); rc == 0 {
		t.Fatalf("expected failure when SetupMode remains 1 after enroll-keys")
	}
	if !strings.Contains(h2.stderr.String(), "still in Setup Mode") {
		t.Fatalf("unexpected stderr: %q", h2.stderr.String())
	}
}

func TestEnableAcceptsFirmwareThatLeavesSetupModeAtNextBoot(t *testing.T) {
	// HP and ASUS/AMI firmware take the PK but report SetupMode=1 until reboot.
	h := newTestHarness(t)
	h.enrollDeferSM = true
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable failed with PK enrolled and SetupMode still 1: %s", h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); err != nil {
		t.Fatalf("pending reboot marker must survive: %v", err)
	}

	// A second run in the same boot must not enroll over the keys just written,
	// and restores the marker an older release removed on its false failure.
	marker := filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	h.cmdLog = nil
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("re-running enable before the reboot failed: %s", h.stderr.String())
	}
	for _, cmd := range h.cmdLog {
		if strings.HasPrefix(cmd, "sbctl enroll-keys") {
			t.Fatalf("must not re-enroll with the PK already in: %v", h.cmdLog)
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("retry must restore the pending reboot marker: %v", err)
	}
}

func TestEnableASUSAndGigabyteOmitFirmwareBuiltin(t *testing.T) {
	for _, vendor := range []string{"ASUSTeK COMPUTER INC.", "Gigabyte Technology Co., Ltd."} {
		t.Run(vendor, func(t *testing.T) {
			h := newTestHarness(t)
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "board_vendor"), []byte(vendor+"\n"), 0o644)
			if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
				t.Fatalf("enable failed: %s", h.stderr.String())
			}
			if !slices.Contains(h.cmdLog, "sbctl enroll-keys --microsoft --custom --ignore-immutable") {
				t.Fatalf("expected --firmware-builtin omitted for %s; log=%v", vendor, h.cmdLog)
			}
		})
	}
}

func TestEnableUserModeAppendPreservesOwnerKeys(t *testing.T) {
	h := newTestHarness(t)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h.mockSBCTLKeysDir(), "PK", "PK.key"), []byte("owner-pk"), 0o600)
	writeFile(t, filepath.Join(h.mockSBCTLKeysDir(), "KEK", "KEK.key"), []byte("owner-kek"), 0o600)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("User Mode append failed: %s", h.stderr.String())
	}
	if slices.Contains(h.cmdLog, "sbctl create-keys") {
		t.Fatalf("must not recreate owner keys: %v", h.cmdLog)
	}
	for _, cmd := range h.cmdLog {
		if strings.HasPrefix(cmd, "chattr ") {
			t.Fatalf("must not invoke chattr (sbctl --ignore-immutable handles it): %v", h.cmdLog)
		}
	}
	wantAppend := "sbctl enroll-keys --custom --append --partial db --ignore-immutable"
	if !slices.Contains(h.cmdLog, wantAppend) {
		t.Fatalf("expected %q in log %v", wantAppend, h.cmdLog)
	}
	if pk, _ := os.ReadFile(filepath.Join(h.mockSBCTLKeysDir(), "PK", "PK.key")); string(pk) != "owner-pk" {
		t.Fatalf("owner PK key modified")
	}
}

func TestEnableUserModeNonSbctlRefusalLeavesLoaderUntouched(t *testing.T) {
	h := newTestHarness(t)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected refusal in User Mode without sbctl keys")
	}
	if !strings.Contains(h.stderr.String(), "Setup Mode") {
		t.Fatalf("expected Setup Mode guidance, got %q", h.stderr.String())
	}
	for _, forbidden := range []string{"omarchy-boot-sync secure-stage", "omarchy-boot-sync secure-enable"} {
		if slices.Contains(h.cmdLog, forbidden) {
			t.Fatalf("must not invoke %q after refused enrollment: %v", forbidden, h.cmdLog)
		}
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, "efivars-backup")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused User Mode must not create efivars-backup, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(h.mockSBCTLKeysDir(), "custom", "db", "omarchy-secure-boot-ca.der")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused User Mode must not stage custom CA, err=%v", err)
	}
}

func TestEnableIdempotentWhenCAAlreadyInDBAndUserMode(t *testing.T) {
	h := newTestHarness(t)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("idempotent enable failed: %s", h.stderr.String())
	}
	for _, cmd := range h.cmdLog {
		if strings.HasPrefix(cmd, "sbctl enroll-keys") || strings.HasPrefix(cmd, "sbctl create-keys") {
			t.Fatalf("should not enroll when CA already in db in User Mode: %v", h.cmdLog)
		}
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, "efivars-backup")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("idempotent enable must not create efivars-backup, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(h.mockSBCTLKeysDir(), "custom", "db", "omarchy-secure-boot-ca.der")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("idempotent enable must not stage custom CA, err=%v", err)
	}

	// Interactive enable on an already-enabled machine prints a one-liner without prompting.
	h2 := newTestHarness(t)
	writeFile(t, filepath.Join(h2.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
	writeEFIVarByte(t, h2.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h2.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h2.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h2.ca.der), 0o644)
	if rc := run([]string{"enable"}, h2.cfg); rc != 0 {
		t.Fatalf("interactive enable when already enabled failed (rc=%d): %s", rc, h2.stderr.String())
	}
	if got := strings.TrimSpace(h2.stdout.String()); got != "Omarchy Secure Boot is already enabled. Run 'sudo omarchy-boot-secure status' to check posture." {
		t.Fatalf("unexpected already-enabled output: %q", got)
	}
	if len(h2.cmdLog) != 0 {
		t.Fatalf("already-enabled short-circuit should not run commands: %v", h2.cmdLog)
	}

	// Explicit --yes on an already-enabled machine still runs the full check/enable refresh path.
	h3 := newTestHarness(t)
	writeFile(t, filepath.Join(h3.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
	writeEFIVarByte(t, h3.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h3.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h3.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h3.ca.der), 0o644)
	if rc := run([]string{"enable", "--yes"}, h3.cfg); rc != 0 {
		t.Fatalf("enable --yes when already enabled failed (rc=%d): %s", rc, h3.stderr.String())
	}
	for _, want := range []string{"omarchy-boot-sync secure-check", "omarchy-boot-sync secure-enable"} {
		if !slices.Contains(h3.cmdLog, want) {
			t.Fatalf("enable --yes should run %q on already-enabled machine: %v", want, h3.cmdLog)
		}
	}
	for _, cmd := range h3.cmdLog {
		if strings.HasPrefix(cmd, "sbctl enroll-keys") || strings.HasPrefix(cmd, "sbctl create-keys") {
			t.Fatalf("enable --yes should not re-enroll when CA already in db: %v", h3.cmdLog)
		}
	}
}

func TestEnableWindowsBitLockerWarning(t *testing.T) {
	h := newTestHarness(t)
	writeFile(t, filepath.Join(h.cfg.ESPDir, "EFI", "Microsoft", "Boot", "BOOTMGFW.EFI"), []byte("win"), 0o644)
	h.cfg.Stdin = strings.NewReader("n\n")

	if rc := run([]string{"enable"}, h.cfg); rc != 0 {
		t.Fatalf("abort should exit 0, got %d (%s)", rc, h.stderr.String())
	}
	out := h.stdout.String()
	for _, want := range []string{
		"Windows Boot Manager detected",
		"manage-bde -protectors -disable C: -RebootCount 0",
		"manage-bde -protectors -enable C:",
		"Aborted.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
	if slices.Contains(h.cmdLog, "sbctl enroll-keys --microsoft --custom --ignore-immutable --firmware-builtin") {
		t.Fatalf("aborted enable must not enroll keys")
	}
}

func TestSBCTLFilesJSONCleanup(t *testing.T) {
	h := newTestHarness(t)
	// Verify sbctl --json --config setup --print-config resolves custom keydir & files_db.
	customDB := filepath.Join(h.root, "custom-sbctl", "files.json")
	customKeys := filepath.Join(h.root, "custom-keys")
	h.cfg.SBCTLFilesJSON = ""
	h.cfg.SBCTLKeysDir = ""
	writeFile(t, h.cfg.SBCTLConf, []byte("files_db: "+customDB+"\n"), 0o644)
	confJSON, _ := json.Marshal(sbctlRuntimeConfig{Keydir: customKeys, FilesDB: customDB})
	h.sbctlConfJSON = string(confJSON)

	unsignedLoader := strings.TrimSuffix(h.cfg.SignedLoader, ".signed")
	// Use mixed-case VFAT path to prove case-insensitive ESP matching.
	espLoaderMixed := filepath.Join(h.cfg.ESPDir, "efi", "systemd", "SYSTEMD-BOOTX64.EFI")
	espFallback := filepath.Join(h.cfg.ESPDir, "EFI", "BOOT", "BOOTX64.EFI")
	espKernel := filepath.Join(h.cfg.ESPDir, "omarchy-01234567", "live", "vmlinuz")
	storeKernel := filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz")
	modKernel := filepath.Join(h.cfg.ModulesDir, "7.3.6-6-omarchy", "vmlinuz")
	unrelated := filepath.Join(h.cfg.ESPDir, "EFI", "other", "unrelated.efi")

	writeFile(t, espFallback, []byte("systemd-boot binary"), 0o644)

	files := map[string]sbctlFileEntry{
		unsignedLoader: {File: unsignedLoader, OutputFile: h.cfg.SignedLoader},
		espLoaderMixed: {File: espLoaderMixed, OutputFile: espLoaderMixed},
		espFallback:    {File: espFallback, OutputFile: espFallback},
		espKernel:      {File: espKernel, OutputFile: espKernel},
		storeKernel:    {File: storeKernel, OutputFile: storeKernel},
		modKernel:      {File: modKernel, OutputFile: modKernel},
		unrelated:      {File: unrelated, OutputFile: unrelated},
	}
	raw, _ := json.Marshal(files)
	writeFile(t, customDB, raw, 0o644)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable failed: %s", h.stderr.String())
	}

	for _, want := range []string{unsignedLoader, espLoaderMixed, espFallback, espKernel, storeKernel, modKernel} {
		if !slices.Contains(h.cmdLog, "sbctl remove-file "+want) {
			t.Fatalf("expected remove-file %s in log %v", want, h.cmdLog)
		}
	}
	if slices.Contains(h.cmdLog, "sbctl remove-file "+unrelated) {
		t.Fatalf("must not remove unrelated sbctl entry")
	}
	// Entries whose output_file targets another distro must not be matched even when
	// key/file is Arch's unsigned systemd-boot or an Omarchy source binary.
	hOut := newTestHarness(t)
	hOutUnsigned := strings.TrimSuffix(hOut.cfg.SignedLoader, ".signed")
	otherDistroOut := filepath.Join(hOut.cfg.ESPDir, "EFI", "arch", "systemd-bootx64.efi")
	rawOut, _ := json.Marshal(map[string]sbctlFileEntry{
		hOutUnsigned:          {File: hOutUnsigned, OutputFile: otherDistroOut},
		hOut.cfg.SignedLoader: {File: hOut.cfg.SignedLoader, OutputFile: otherDistroOut},
	})
	writeFile(t, hOut.cfg.SBCTLFilesJSON, rawOut, 0o644)
	if got, err := sbctlTrackedOmarchyPaths(hOut.cfg); err != nil || len(got) != 0 {
		t.Fatalf("non-Omarchy output_file tracked paths = %v (err=%v), want empty", got, err)
	}

	// Missing BOOTX64.EFI will be populated by omarchy-boot-sync, so a tracked entry must be matched.
	hMissing := newTestHarness(t)
	missingFallback := filepath.Join(hMissing.cfg.ESPDir, "EFI", "BOOT", "BOOTX64.EFI")
	rawMissing, _ := json.Marshal(map[string]sbctlFileEntry{
		missingFallback: {File: missingFallback, OutputFile: missingFallback},
	})
	writeFile(t, hMissing.cfg.SBCTLFilesJSON, rawMissing, 0o644)
	gotMissing, err := sbctlTrackedOmarchyPaths(hMissing.cfg)
	if err != nil || !slices.Equal(gotMissing, []string{missingFallback}) {
		t.Fatalf("missing BOOTX64.EFI tracked paths = %v (err=%v), want [%s]", gotMissing, err, missingFallback)
	}
	// Third-party BOOTX64.EFI (e.g. Windows) must NOT be matched.
	writeFile(t, missingFallback, []byte("Microsoft Windows Boot Manager"), 0o644)
	gotThirdParty, err := sbctlTrackedOmarchyPaths(hMissing.cfg)
	if err != nil || len(gotThirdParty) != 0 {
		t.Fatalf("third-party BOOTX64.EFI tracked paths = %v (err=%v), want empty", gotThirdParty, err)
	}
	// Unreadable tracked BOOTX64.EFI must return an error instead of looking third-party.
	_ = os.Remove(missingFallback)
	if err := os.MkdirAll(missingFallback, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := sbctlTrackedOmarchyPaths(hMissing.cfg); err == nil {
		t.Fatalf("expected error when tracked BOOTX64.EFI cannot be read")
	}

	// Failure in sbctl remove-file must fail enable, never silently succeed.
	h2 := newTestHarness(t)
	h2.removeFileErr = errors.New("permission denied")
	raw2, _ := json.Marshal(map[string]sbctlFileEntry{
		filepath.Join(h2.cfg.ESPDir, "EFI", "systemd", "systemd-bootx64.efi"): {},
	})
	writeFile(t, h2.cfg.SBCTLFilesJSON, raw2, 0o644)
	if rc := run([]string{"enable", "--yes"}, h2.cfg); rc == 0 {
		t.Fatalf("expected failure when sbctl remove-file fails")
	}
	if slices.Contains(h2.cmdLog, "omarchy-boot-sync secure-enable") {
		t.Fatalf("must not activate entries when sbctl remove-file failed")
	}

	// Malformed files.json must fail cleanly.
	writeFile(t, customDB, []byte("{bad json"), 0o644)
	if _, err := sbctlTrackedOmarchyPaths(h.cfg); err == nil {
		t.Fatalf("expected error on malformed files.json")
	}
}

func TestManagedSBCTLPostGuard(t *testing.T) {
	t.Run("install_execute_and_keep_on_disable", func(t *testing.T) {
		h := newTestHarness(t)
		delegateLog := filepath.Join(h.root, "delegated.log")
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\necho \"$1\" >> \""+delegateLog+"\"\n"), 0o755)

		if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
			t.Fatalf("enable failed: %s", h.stderr.String())
		}

		guard := filepath.Join(h.cfg.InitcpioPostDir, "sbctl")
		data, err := os.ReadFile(guard)
		if err != nil {
			t.Fatalf("guard missing: %v", err)
		}
		if !strings.Contains(string(data), sbctlPostGuardMarker) {
			t.Fatalf("guard missing marker:\n%s", string(data))
		}
		info, _ := os.Stat(guard)
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("guard perm=%o, want 755", info.Mode().Perm())
		}

		// Execute the generated hook script on Linux/macOS with bash and a stub sbverify.
		if bashPath, err := exec.LookPath("bash"); err == nil {
			stubBin := filepath.Join(h.root, "stubbin")
			writeFile(t, filepath.Join(stubBin, "sbverify"), []byte(`#!/usr/bin/env bash
target="${@: -1}"
if [[ $1 == "--list" ]]; then
  grep -q "SIGNED-BY-OMARCHY-CA" "$target" && echo "signature 1"
  grep -q "RESIGNED-BY-SBCTL" "$target" && echo "signature 2"
  exit 0
fi
grep -q "SIGNED-BY-OMARCHY-CA" "$target"
`), 0o755)
			signedImg := filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz")
			cmd := exec.CommandContext(t.Context(), bashPath, guard, signedImg, "", "")
			cmd.Env = append(os.Environ(), "PATH="+stubBin+":"+os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("guard on signed kernel failed: %v\n%s", err, out)
			}
			if _, err := os.Stat(delegateLog); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("guard must skip delegation for Omarchy-signed kernel")
			}

			dualSignedImg := filepath.Join(h.root, "dual-signed-vmlinuz")
			writeFile(t, dualSignedImg, []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
			cmdDual := exec.CommandContext(t.Context(), bashPath, guard, dualSignedImg, "", "")
			cmdDual.Env = append(os.Environ(), "PATH="+stubBin+":"+os.Getenv("PATH"))
			if out, err := cmdDual.CombinedOutput(); err != nil {
				t.Fatalf("guard on dual-signed Omarchy kernel failed: %v\n%s", err, out)
			}
			if _, err := os.Stat(delegateLog); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("guard must not delegate already-resigned Omarchy kernel to sbctl")
			}

			otherImg := filepath.Join(h.root, "other-vmlinuz")
			writeFile(t, otherImg, []byte("UNSIGNED-OTHER-KERNEL\n"), 0o644)
			cmd2 := exec.CommandContext(t.Context(), bashPath, guard, otherImg, "", "")
			cmd2.Env = append(os.Environ(), "PATH="+stubBin+":"+os.Getenv("PATH"))
			if out, err := cmd2.CombinedOutput(); err != nil {
				t.Fatalf("guard on other kernel failed: %v\n%s", err, out)
			}
			got, _ := os.ReadFile(delegateLog)
			if strings.TrimSpace(string(got)) != otherImg {
				t.Fatalf("expected delegation of %s, got %q", otherImg, string(got))
			}
		}

		// Simulate reboot (new boot_id) before normal disable.
		writeFile(t, h.cfg.ProcBootID, []byte("22222222-2222-2222-2222-222222222222\n"), 0o644)
		// Disable keeps the managed guard in place because local sbctl keys
		// remain on disk; without it, the next mkinitcpio rebuild re-signs
		// Omarchy kernels in place.
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc != 0 {
			t.Fatalf("disable failed: %s", h.stderr.String())
		}
		kept, err := os.ReadFile(guard)
		if err != nil {
			t.Fatalf("expected managed guard preserved on disable, err=%v", err)
		}
		if !strings.Contains(string(kept), sbctlPostGuardMarker) {
			t.Fatalf("preserved guard missing marker:\n%s", string(kept))
		}
	})

	t.Run("refuses_custom_hook_before_nvram_mutation", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		guard := filepath.Join(h.cfg.InitcpioPostDir, "sbctl")
		custom := "#!/usr/bin/bash\n# user custom hook\n"
		writeFile(t, guard, []byte(custom), 0o755)

		if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
			t.Fatalf("expected refusal when custom /etc/initcpio/post/sbctl exists")
		}
		if !strings.Contains(h.stderr.String(), "refusing to overwrite custom") {
			t.Fatalf("unexpected stderr: %q", h.stderr.String())
		}
		for _, cmd := range h.cmdLog {
			if strings.HasPrefix(cmd, "sbctl enroll-keys") {
				t.Fatalf("must refuse custom hook before mutating NVRAM: %v", h.cmdLog)
			}
		}
		if got, _ := os.ReadFile(guard); string(got) != custom {
			t.Fatalf("custom hook was modified")
		}
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc != 0 {
			t.Fatalf("disable failed: %s", h.stderr.String())
		}
		if got, _ := os.ReadFile(guard); string(got) != custom {
			t.Fatalf("disable must not delete custom non-managed hook")
		}
	})
}

func TestDisableSafetyGuards(t *testing.T) {
	t.Run("refuses_when_secure_boot_enforced_even_with_signing_required", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsigning=required\nsecure_boot=enabled\n"), 0o644)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
			t.Fatalf("expected disable refusal while SB enforced even with signing=required")
		}
		if !strings.Contains(h.stderr.String(), "still enabled in UEFI firmware") {
			t.Fatalf("unexpected stderr: %q", h.stderr.String())
		}
	})

	t.Run("fails_closed_when_efivar_unreadable_or_invalid", func(t *testing.T) {
		h := newTestHarness(t)
		_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "SecureBoot-"+efiGlobalGUID))
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
			t.Fatalf("expected fail-closed when SecureBoot efivar unreadable")
		}

		// Invalid boolean byte value (2) or extra trailing byte must fail closed.
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 2)
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
			t.Fatalf("expected fail-closed on invalid SecureBoot value 2")
		}
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "SecureBoot-"+efiGlobalGUID), []byte{6, 0, 0, 0, 0, 0}, 0o644)
		if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
			t.Fatalf("expected fail-closed on 6-byte SecureBoot efivar")
		}
	})

	t.Run("force_overrides_enforced_sb", func(t *testing.T) {
		h := newTestHarness(t)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		if rc := run([]string{"disable", "--yes", "--force"}, h.cfg); rc != 0 {
			t.Fatalf("disable --force failed: %s", h.stderr.String())
		}
		if !slices.Contains(h.cmdLog, "omarchy-boot-sync secure-disable") {
			t.Fatalf("expected secure-disable in log: %v", h.cmdLog)
		}
	})
}

func makePassingStatus(t *testing.T) *testHarness {
	t.Helper()
	h := newTestHarness(t)
	writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
	writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\n"), 0o755)
	if _, err := installSBCTLPostGuard(h.cfg); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestStatusAll15Checks(t *testing.T) {

	t.Run("all_15_pass", func(t *testing.T) {
		h := makePassingStatus(t)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0, got %d:\n%s", rc, h.stdout.String())
		}
		lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
		if len(lines) != 15 {
			t.Fatalf("expected 15 status lines, got %d:\n%s", len(lines), h.stdout.String())
		}
		for _, line := range lines {
			if !strings.HasPrefix(line, "PASS  ") {
				t.Fatalf("unexpected non-PASS line: %q", line)
			}
		}
	})

	t.Run("lockdown_confidentiality_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "security", "lockdown"), []byte("none integrity [confidentiality]\n"), 0o644)
		writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=confidentiality iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected confidentiality lockdown to pass:\n%s", h.stdout.String())
		}
	})

	t.Run("lockdown_raised_to_confidentiality_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		// Linux lockdown is monotonic: booted with lockdown=integrity, raised at runtime to confidentiality.
		writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "security", "lockdown"), []byte("none integrity [confidentiality]\n"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected runtime-raised confidentiality lockdown to pass:\n%s", h.stdout.String())
		}
	})

	t.Run("iommu_passthrough_kstrtobool_false_passes", func(t *testing.T) {
		for _, val := range []string{"off", "no", "false", "n", "N", "0"} {
			h := makePassingStatus(t)
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough="+val+" sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
			if rc := run([]string{"status"}, h.cfg); rc != 0 {
				t.Fatalf("expected iommu.passthrough=%s to pass:\n%s", val, h.stdout.String())
			}
		}
	})

	t.Run("quoted_double_dash_and_invalid_iommu_trailing_pass", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, h.cfg.ProcCmdline, []byte(`root=UUID=1 note="a -- b" lockdown=integrity iommu.passthrough=0 iommu.passthrough=bogus sysctl.kernel.kexec_load_disabled=1`+"\n"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected quoted -- and ignored invalid iommu.passthrough to pass:\n%s", h.stdout.String())
		}
	})

	t.Run("mixed_dma_and_identity_iommu_groups_pass", func(t *testing.T) {
		h := makePassingStatus(t)
		writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected mixed DMA + identity groups with iommu.passthrough=0 to pass:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  IOMMU                  1/2 DMA groups (1 identity)") {
			t.Fatalf("unexpected IOMMU line:\n%s", h.stdout.String())
		}
	})

	t.Run("tpm_sha1_only_bank_passes", func(t *testing.T) {
		h := makePassingStatus(t)
		tpmDir := filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0")
		if err := os.Rename(filepath.Join(tpmDir, "pcr-sha256"), filepath.Join(tpmDir, "pcr-sha1")); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status pass with SHA-1-only TPM 2.0 PCR bank:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  TPM 2.0                version=2; SHA-1 PCR bank active\n") {
			t.Fatalf("unexpected TPM 2.0 line:\n%s", h.stdout.String())
		}
	})

	t.Run("tpm_sha256_and_sha1_banks_keep_plain_status", func(t *testing.T) {
		h := makePassingStatus(t)
		if err := os.MkdirAll(filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status pass with SHA-256 + SHA-1 banks:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "PASS  TPM 2.0                version=2\n") {
			t.Fatalf("unexpected TPM 2.0 line:\n%s", h.stdout.String())
		}
	})

	failCases := []struct {
		name   string
		mutate func(*testHarness)
		label  string
	}{
		{"unsigned_module_taint", func(h *testHarness) {
			writeFile(t, h.cfg.ProcTainted, []byte("12288\n"), 0o644)
		}, "unsigned modules"},
		{"iommu_all_identity", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "0", "type"), []byte("identity\n"), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
		}, "IOMMU"},
		{"iommu_blocked_group", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("blocked\n"), 0o644)
		}, "IOMMU"},
		{"iommu_non_exact_dma_prefix", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("DMA-bogus\n"), 0o644)
		}, "IOMMU"},
		{"iommu_passthrough_override", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu.passthrough=1\n"), 0o644)
		}, "IOMMU"},
		{"iommu_pt_override", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu=pt\n"), 0o644)
		}, "IOMMU"},
		{"iommu_missing_passthrough_off", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity\n"), 0o644)
		}, "IOMMU"},
		{"iommu_after_double_dash", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity sysctl.kernel.kexec_load_disabled=1 -- iommu.passthrough=0\n"), 0o644)
		}, "IOMMU"},
		{"iommu_passthrough_on_override", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu.passthrough=on sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
		}, "IOMMU"},
		{"iommu_passthrough_quoted_override", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte(`root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu.passthrough="1" sysctl.kernel.kexec_load_disabled=1`+"\n"), 0o644)
		}, "IOMMU"},
		{"lockdown_after_double_dash", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1 -- lockdown=integrity\n"), 0o644)
		}, "lockdown"},
		{"esp_loader_resigned", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.ESPDir, "EFI", "systemd", "systemd-bootx64.efi"), []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
		}, "ESP loader"},
		{"esp_kernel_resigned", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.ESPDir, "omarchy-01234567", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)
		}, "ESP kernel"},
		{"missing_type1_conf", func(h *testHarness) {
			_ = os.Remove(filepath.Join(h.cfg.ESPDir, "loader", "entries", "omarchy-01234567-live.conf"))
		}, "ESP kernel"},
		{"missing_type1_initramfs", func(h *testHarness) {
			_ = os.Remove(filepath.Join(h.cfg.ESPDir, "omarchy-01234567", "live", "initramfs.img"))
		}, "ESP kernel"},
		{"unguarded_sbctl_hook", func(h *testHarness) {
			_ = os.Remove(filepath.Join(h.cfg.InitcpioPostDir, "sbctl"))
		}, "mkinitcpio sbctl hook"},
		{"ca_not_in_db", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(makeTestCert(t, "Other").der), 0o644)
		}, "omarchy CA in db"},
		{"kexec_enabled", func(h *testHarness) {
			writeFile(t, h.cfg.ProcKexec, []byte("0\n"), 0o644)
		}, "kexec disabled"},
		{"kexec_cmdline_missing", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0\n"), 0o644)
		}, "kexec disabled"},
		{"kexec_cmdline_after_double_dash", func(h *testHarness) {
			writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0 -- sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
		}, "kexec disabled"},
		{"tpm_missing_pcr_bank", func(h *testHarness) {
			_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha256"))
		}, "TPM 2.0                version=2; no active SHA-256 or SHA-1 PCR bank"},
		{"bpf_missing", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "security", "lsm"), []byte("lockdown,yama\n"), 0o644)
		}, "BPF LSM + BTF"},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			h := makePassingStatus(t)
			tc.mutate(h)
			if rc := run([]string{"status"}, h.cfg); rc == 0 {
				t.Fatalf("expected status failure for %s:\n%s", tc.name, h.stdout.String())
			}
			if !strings.Contains(h.stdout.String(), "FAIL  "+tc.label) {
				t.Fatalf("expected FAIL for %q in:\n%s", tc.label, h.stdout.String())
			}
		})
	}
}

func TestDisableRefusesPendingRebootUntilNextBoot(t *testing.T) {
	h := newTestHarness(t)
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable failed: %s", h.stderr.String())
	}
	// Right after Setup Mode enable, SecureBoot still reads 0 in Linux until reboot.
	// Disable without --force must refuse on the same boot_id.
	if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected disable refusal before reboot")
	}
	if !strings.Contains(h.stderr.String(), "enrolled during this boot") {
		t.Fatalf("unexpected stderr: %q", h.stderr.String())
	}

	// After a reboot (new boot_id) with SecureBoot=0, normal disable succeeds.
	h.stderr.Reset()
	writeFile(t, h.cfg.ProcBootID, []byte("22222222-2222-2222-2222-222222222222\n"), 0o644)
	if rc := run([]string{"disable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("disable after reboot with SB off should succeed: %s", h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pending-reboot marker cleaned up, err=%v", err)
	}
}

func TestSBCTLConfigJSONErrorFailsClosed(t *testing.T) {
	h := newTestHarness(t)
	h.cfg.SBCTLFilesJSON = ""
	h.cfg.SBCTLKeysDir = ""
	writeFile(t, h.cfg.SBCTLConf, []byte("keydir: /etc/bad\n"), 0o644)
	h.sbctlConfJSON = "{invalid json"
	if _, _, err := resolveSBCTLPaths(h.cfg); err == nil {
		t.Fatalf("expected error on invalid sbctl config JSON")
	}
	h.sbctlConfErr = errors.New("sbctl config broken")
	if _, _, err := resolveSBCTLPaths(h.cfg); err == nil {
		t.Fatalf("expected error when sbctl --print-config fails")
	}
}

func TestStatusValidatesType1ConfSemantics(t *testing.T) {
	cases := []struct {
		name string
		conf string
	}{
		{
			"initrd_parent_traversal",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /../etc/machine-id\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"missing_earlier_initrd",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /missing-ucode.img\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"missing_initrd",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"last_linux_overrides_to_wrong_kernel",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\nlinux /other/unsigned\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"missing_secure_boot_options",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 rw\n",
		},
		{
			"options_iommu_overridden_by_pt",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu=pt sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"options_iommu_quoted_override",
			`title Omarchy` + "\n" + `linux /omarchy-01234567/live/vmlinuz` + "\n" + `initrd /omarchy-01234567/live/initramfs.img` + "\n" + `options root=UUID=1 lockdown=integrity iommu.passthrough=0 iommu.passthrough="1" sysctl.kernel.kexec_load_disabled=1` + "\n",
		},
		{
			"options_after_double_dash",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 -- lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"conflicting_efi_key",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\nefi /EFI/other/boot.efi\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"conflicting_uki_key",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\nuki /EFI/Linux/other.efi\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"external_devicetree_key",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ndevicetree /dtbs/board.dtb\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
		{
			"external_devicetree_overlay_key",
			"title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ndevicetree-overlay /dtbs/overlay.dtbo\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
			writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
			writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
			writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
			writeFile(t, filepath.Join(h.cfg.ESPDir, "loader", "entries", "omarchy-01234567-live.conf"), []byte(tc.conf), 0o644)
			if rc := run([]string{"status"}, h.cfg); rc == 0 {
				t.Fatalf("expected status FAIL for %s", tc.name)
			}
			if !strings.Contains(h.stdout.String(), "FAIL  ESP kernel") {
				t.Fatalf("expected FAIL ESP kernel in:\n%s", h.stdout.String())
			}
		})
	}
}

func TestFailedSetupModeEnrollClearsPendingRebootMarker(t *testing.T) {
	// Case 1: enrollment fails while SetupMode remains 1 -> marker cleared, disable succeeds.
	h := newTestHarness(t)
	h.enrollErr = errors.New("firmware rejected enrollment")
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected enable failure when enrollment fails")
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pending-reboot marker removed when SetupMode remained 1, err=%v", err)
	}
	h.stderr.Reset()
	if rc := run([]string{"disable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("expected disable to succeed after failed Setup Mode enrollment: %s", h.stderr.String())
	}

	// Case 2: enrollment flips SetupMode to 0 before failing -> marker kept, disable refuses.
	h = newTestHarness(t)
	h.enrollErr = errors.New("post-PK verification error")
	h.onEnroll = func() { writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0) }
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected enable failure")
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); err != nil {
		t.Fatalf("expected pending-reboot marker kept when SetupMode became 0, err=%v", err)
	}
	h.stderr.Reset()
	if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected disable refusal when SetupMode became 0")
	}

	// Case 3: enrollment fails and SetupMode cannot be read -> marker kept, disable refuses.
	h = newTestHarness(t)
	h.enrollErr = errors.New("efivar read failure")
	h.onEnroll = func() { _ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "SetupMode-"+efiGlobalGUID)) }
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected enable failure")
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); err != nil {
		t.Fatalf("expected pending-reboot marker kept when SetupMode read fails, err=%v", err)
	}
	h.stderr.Reset()
	if rc := run([]string{"disable", "--yes"}, h.cfg); rc == 0 {
		t.Fatalf("expected disable refusal when SetupMode read failed")
	}
}

func TestHasDefaultEFIVarsRequiresVolatileGlobalVar(t *testing.T) {
	t.Run("non_volatile_dbDefault_ignored", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "dbDefault-"+efiGlobalGUID), []byte{0x07, 0, 0, 0, 1}, 0o644)
		if ok, err := hasDefaultEFIVars(h.cfg); err != nil || ok {
			t.Fatalf("non-volatile dbDefault (attr=0x07) got (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("wrong_guid_dbDefault_ignored", func(t *testing.T) {
		h := newTestHarness(t)
		_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "dbDefault-"+efiGlobalGUID))
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "dbDefault-00000000-0000-0000-0000-000000000000"), []byte{0x06, 0, 0, 0, 1}, 0o644)
		if ok, err := hasDefaultEFIVars(h.cfg); err != nil || ok {
			t.Fatalf("dbDefault under non-EFI_GLOBAL_VARIABLE GUID got (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("volatile_KEKDefault_accepted", func(t *testing.T) {
		h := newTestHarness(t)
		_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "dbDefault-"+efiGlobalGUID))
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "KEKDefault-"+efiGlobalGUID), []byte{0x06, 0, 0, 0, 1}, 0o644)
		if ok, err := hasDefaultEFIVars(h.cfg); err != nil || !ok {
			t.Fatalf("volatile KEKDefault under EFI_GLOBAL_VARIABLE got (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("unreadable_dbDefault_returns_error", func(t *testing.T) {
		h := newTestHarness(t)
		dbDef := filepath.Join(h.cfg.EFIVarsDir, "dbDefault-"+efiGlobalGUID)
		_ = os.Remove(dbDef)
		if err := os.MkdirAll(dbDef, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := hasDefaultEFIVars(h.cfg); err == nil {
			t.Fatalf("expected error on unreadable dbDefault")
		}
	})
}

func TestSetupModePartialKeysRunsCreateKeys(t *testing.T) {
	h := newTestHarness(t)
	// PK.key exists, but KEK.key and db.key are missing: must run sbctl create-keys without overwriting PK.key.
	pkPath := filepath.Join(h.mockSBCTLKeysDir(), "PK", "PK.key")
	writeFile(t, pkPath, []byte("partial-pk"), 0o600)
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable failed: %s", h.stderr.String())
	}
	if !slices.Contains(h.cmdLog, "sbctl create-keys") {
		t.Fatalf("expected sbctl create-keys when KEK/db keys are missing: %v", h.cmdLog)
	}
	if pk, _ := os.ReadFile(pkPath); string(pk) != "partial-pk" {
		t.Fatalf("existing PK.key was overwritten: got %q", string(pk))
	}
}

func TestResolveSBCTLPathsLegacyDir(t *testing.T) {
	h := newTestHarness(t)
	h.cfg.SBCTLKeysDir = ""
	h.cfg.SBCTLFilesJSON = ""
	if err := os.MkdirAll(h.cfg.SBCTLLegacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keysDir, filesDB, err := resolveSBCTLPaths(h.cfg)
	if err != nil {
		t.Fatalf("resolveSBCTLPaths: %v", err)
	}
	wantKeys := filepath.Join(h.cfg.SBCTLLegacyDir, "keys")
	wantDB := filepath.Join(h.cfg.SBCTLLegacyDir, "files.db")
	if keysDir != wantKeys || filesDB != wantDB {
		t.Fatalf("got (%q, %q), want (%q, %q)", keysDir, filesDB, wantKeys, wantDB)
	}
}

func TestDefaultConfigEnvOverrides(t *testing.T) {
	t.Setenv("OMARCHY_BOOT_ESP", "/custom/esp")
	t.Setenv("OMARCHY_BOOT_XBOOTLDR", "/custom/boot")
	t.Setenv("OMARCHY_PATH", "/opt/omarchy")
	cfg := defaultConfig()
	esp, boot, err := cfg.bootPartitions()
	if err != nil || esp != "/custom/esp" || boot != "/custom/boot" {
		t.Fatalf("bootPartitions() = (%q, %q, %v), want (/custom/esp, /custom/boot, nil)", esp, boot, err)
	}
	if cfg.espDir() != "/custom/esp" {
		t.Fatalf("espDir() = %q, want /custom/esp", cfg.espDir())
	}
	wantDER := "/opt/omarchy/default/boot/omarchy-secure-boot-ca.der"
	wantPEM := "/opt/omarchy/default/boot/omarchy-secure-boot-ca.pem"
	if cfg.CADER != wantDER || cfg.CAPEM != wantPEM {
		t.Fatalf("CA paths = (%q, %q), want (%q, %q)", cfg.CADER, cfg.CAPEM, wantDER, wantPEM)
	}

	t.Setenv("OMARCHY_BOOT_ESP", "")
	t.Setenv("OMARCHY_BOOT_XBOOTLDR", "/custom/boot")
	cfgOnlyBoot := defaultConfig()
	cfgOnlyBoot.RunCmd = func(name string, _ ...string) ([]byte, []byte, error) {
		if name != "omarchy-boot-partitions" {
			return nil, nil, errors.New("unexpected command: " + name)
		}
		return []byte("/efi\t/boot\n"), nil, nil
	}
	if esp, boot, err := cfgOnlyBoot.bootPartitions(); err != nil || esp != "/efi" || boot != "/boot" {
		t.Fatalf("bootPartitions() with only OMARCHY_BOOT_XBOOTLDR = (%q, %q, %v), want (/efi, /boot, nil)", esp, boot, err)
	}
}

func TestKexecCmdlineSlashFormPasses(t *testing.T) {
	h := newTestHarness(t)
	writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
	writeFile(t, h.cfg.ProcCmdline, []byte("root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl/kernel/kexec_load_disabled=1\n"), 0o644)
	writeFile(t, filepath.Join(h.cfg.ESPDir, "loader", "entries", "omarchy-01234567-live.conf"),
		[]byte("title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 lockdown=integrity iommu.passthrough=0 sysctl/kernel/kexec_load_disabled=1\n"), 0o644)
	if rc := run([]string{"status"}, h.cfg); rc != 0 {
		t.Fatalf("expected sysctl/kernel/kexec_load_disabled=1 to pass status:\n%s", h.stdout.String())
	}
}

func TestAArch64Support(t *testing.T) {
	newAArch64Harness := func(t *testing.T, arch Arch) *testHarness {
		t.Helper()
		h := newTestHarness(t)
		h.cfg.Arch = arch
		_ = os.Remove(h.cfg.SignedLoader)
		_ = os.Remove(filepath.Join(h.cfg.ESPDir, "EFI", "systemd", "systemd-bootx64.efi"))
		h.cfg.SignedLoader = filepath.Join(h.root, "usr", "systemd-bootaa64.efi.signed")
		writeFile(t, h.cfg.SignedLoader, []byte("SIGNED-BY-OMARCHY-CA aa64 loader\n"), 0o644)
		writeFile(t, filepath.Join(h.cfg.ESPDir, "EFI", "systemd", "systemd-bootaa64.efi"), []byte("SIGNED-BY-OMARCHY-CA aa64 loader\n"), 0o644)
		return h
	}

	t.Run("default_signed_loader_paths", func(t *testing.T) {
		for _, tc := range []struct {
			arch Arch
			want string
		}{
			{ArchX86_64, "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed"},
			{ArchAArch64, "/usr/lib/systemd/boot/efi/systemd-bootaa64.efi.signed"},
		} {
			if got := defaultSignedLoader(tc.arch); got != tc.want {
				t.Fatalf("defaultSignedLoader(%q) = %q, want %q", tc.arch, got, tc.want)
			}
		}
	})

	t.Run("preflight_passes_for_aarch64", func(t *testing.T) {
		h := newAArch64Harness(t, ArchAArch64)
		if rc := run([]string{"--check"}, h.cfg); rc != 0 {
			t.Fatalf("--check failed for aarch64: %s", h.stderr.String())
		}
	})

	buildIORT := func(nodeTypes ...byte) []byte {
		var body bytes.Buffer
		for _, nt := range nodeTypes {
			node := make([]byte, iortNodeHdrSize)
			node[0] = nt
			binary.LittleEndian.PutUint16(node[1:3], uint16(len(node)))
			body.Write(node)
		}
		hdr := make([]byte, iortHeaderSize)
		copy(hdr[0:4], "IORT")
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(iortHeaderSize+body.Len()))
		binary.LittleEndian.PutUint32(hdr[36:40], uint32(len(nodeTypes)))
		binary.LittleEndian.PutUint32(hdr[40:44], iortHeaderSize)
		return append(hdr, body.Bytes()...)
	}

	t.Run("preflight_accepts_acpi_iort_with_smmu_node", func(t *testing.T) {
		for _, smmuType := range []byte{iortNodeSMMUV12, iortNodeSMMUV3} {
			h := newAArch64Harness(t, ArchAArch64)
			_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups"))
			// ITS Group (0), PCI Root Complex (2), and SMMU (3 or 4).
			writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT"), buildIORT(0, 2, smmuType), 0o644)
			if rc := run([]string{"--check"}, h.cfg); rc != 0 {
				t.Fatalf("--check failed with ACPI IORT SMMU type %d: %s", smmuType, h.stderr.String())
			}
		}
	})

	t.Run("preflight_rejects_acpi_iort_without_smmu_or_malformed", func(t *testing.T) {
		truncated := buildIORT(iortNodeSMMUV3)
		truncated = truncated[:len(truncated)-4]

		badNodeLen := buildIORT(iortNodeSMMUV3)
		binary.LittleEndian.PutUint16(badNodeLen[iortHeaderSize+1:iortHeaderSize+3], 0)

		badSig := buildIORT(iortNodeSMMUV3)
		copy(badSig[0:4], "NOPE")

		badOff := buildIORT(iortNodeSMMUV3)
		binary.LittleEndian.PutUint32(badOff[40:44], 12)

		for _, tc := range []struct {
			name string
			raw  []byte
		}{
			{"its_and_root_complex_only", buildIORT(0, 2)},
			{"empty_nodes", buildIORT()},
			{"short_placeholder", []byte("IORT")},
			{"truncated", truncated},
			{"zero_node_len", badNodeLen},
			{"bad_signature", badSig},
			{"node_offset_inside_header", badOff},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newAArch64Harness(t, ArchAArch64)
				_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups"))
				writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT"), tc.raw, 0o644)
				if rc := run([]string{"--check"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check failure for IORT case %s", tc.name)
				}
				if !strings.Contains(h.stderr.String(), "IOMMU") {
					t.Fatalf("expected IOMMU error for IORT case %s, got %q", tc.name, h.stderr.String())
				}
			})
		}
	})

	t.Run("status_all_15_pass_on_aarch64", func(t *testing.T) {
		h := newAArch64Harness(t, ArchAArch64)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 on aarch64, got %d:\n%s", rc, h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, "systemd-bootaa64.efi") {
			t.Fatalf("status output missing systemd-bootaa64.efi:\n%s", out)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 15 {
			t.Fatalf("expected 15 status lines, got %d:\n%s", len(lines), out)
		}
		for _, line := range lines {
			if !strings.HasPrefix(line, "PASS  ") {
				t.Fatalf("unexpected non-PASS line on aarch64: %q", line)
			}
		}
	})

	t.Run("status_fails_if_aa64_loader_missing_even_with_x64_loader", func(t *testing.T) {
		h := newAArch64Harness(t, ArchAArch64)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
		_ = os.Remove(filepath.Join(h.cfg.ESPDir, "EFI", "systemd", "systemd-bootaa64.efi"))
		writeFile(t, filepath.Join(h.cfg.ESPDir, "EFI", "systemd", "systemd-bootx64.efi"), []byte("SIGNED-BY-OMARCHY-CA aa64 loader\n"), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status FAIL when systemd-bootaa64.efi is missing:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "FAIL  ESP loader") {
			t.Fatalf("expected FAIL ESP loader in:\n%s", h.stdout.String())
		}
	})

	t.Run("sbctl_untracks_aa64_loaders", func(t *testing.T) {
		h := newAArch64Harness(t, ArchAArch64)
		unsignedLoader := strings.TrimSuffix(h.cfg.SignedLoader, ".signed")
		espLoaderMixed := filepath.Join(h.cfg.ESPDir, "efi", "systemd", "SYSTEMD-BOOTAA64.EFI")
		espFallback := filepath.Join(h.cfg.ESPDir, "EFI", "BOOT", "BOOTAA64.EFI")
		unrelated := filepath.Join(h.cfg.ESPDir, "EFI", "other", "unrelated.efi")
		writeFile(t, espFallback, []byte("systemd-boot aa64 binary"), 0o644)

		raw, _ := json.Marshal(map[string]sbctlFileEntry{
			unsignedLoader: {File: unsignedLoader, OutputFile: h.cfg.SignedLoader},
			espLoaderMixed: {File: espLoaderMixed, OutputFile: espLoaderMixed},
			espFallback:    {File: espFallback, OutputFile: espFallback},
			unrelated:      {File: unrelated, OutputFile: unrelated},
		})
		writeFile(t, h.cfg.SBCTLFilesJSON, raw, 0o644)

		if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
			t.Fatalf("enable failed on aarch64: %s", h.stderr.String())
		}
		for _, want := range []string{unsignedLoader, espLoaderMixed, espFallback} {
			if !slices.Contains(h.cmdLog, "sbctl remove-file "+want) {
				t.Fatalf("expected remove-file %s in log %v", want, h.cmdLog)
			}
		}
		if slices.Contains(h.cmdLog, "sbctl remove-file "+unrelated) {
			t.Fatalf("must not remove unrelated sbctl entry")
		}
	})

	t.Run("aarch64_prefers_vmlinuz_efi_signed_beside_raw_vmlinuz", func(t *testing.T) {
		h := newAArch64Harness(t, ArchAArch64)
		signedKernel := []byte("SIGNED-BY-OMARCHY-CA stubble aa64\n")
		// Raw ARM64 Image stays unsigned at vmlinuz (Limine/UKI); signed stubble
		// kernel sits beside it at vmlinuz.efi.signed.
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz"), []byte("RAW-ARM64-IMAGE\n"), 0o644)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz.efi.signed"), signedKernel, 0o644)
		writeFile(t, filepath.Join(h.cfg.ModulesDir, "7.3.6-6-omarchy", "vmlinuz"), []byte("RAW-ARM64-IMAGE\n"), 0o644)
		writeFile(t, filepath.Join(h.cfg.ModulesDir, "7.3.6-6-omarchy", "vmlinuz.efi.signed"), signedKernel, 0o644)
		writeFile(t, filepath.Join(h.cfg.ESPDir, "omarchy-01234567", "live", "vmlinuz"), signedKernel, 0o644)

		if rc := run([]string{"--check"}, h.cfg); rc != 0 {
			t.Fatalf("--check failed with aarch64 vmlinuz.efi.signed: %s", h.stderr.String())
		}

		writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)
		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 on aarch64 with vmlinuz.efi.signed, got %d:\n%s", rc, h.stdout.String())
		}

		// sbctl tracking catches both store and module vmlinuz.efi.signed on aarch64.
		storeSigned := filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz.efi.signed")
		modSigned := filepath.Join(h.cfg.ModulesDir, "7.3.6-6-omarchy", "vmlinuz.efi.signed")
		raw, _ := json.Marshal(map[string]sbctlFileEntry{
			storeSigned: {File: storeSigned, OutputFile: storeSigned},
			modSigned:   {File: modSigned, OutputFile: modSigned},
		})
		writeFile(t, h.cfg.SBCTLFilesJSON, raw, 0o644)
		tracked, err := sbctlTrackedOmarchyPaths(h.cfg)
		if err != nil {
			t.Fatalf("sbctlTrackedOmarchyPaths failed: %v", err)
		}
		if !slices.Contains(tracked, storeSigned) || !slices.Contains(tracked, modSigned) {
			t.Fatalf("expected vmlinuz.efi.signed paths in tracked list, got %v", tracked)
		}

		// Without vmlinuz.efi.signed, preflight fails closed and suggests linux-omarchy-efi-signed
		// both when sbverify reports zero signatures and when sbverify fails to parse raw vmlinuz.
		_ = os.Remove(storeSigned)
		h.stderr.Reset()
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when only unsigned raw vmlinuz is present")
		}
		if !strings.Contains(h.stderr.String(), "linux-omarchy-efi-signed") {
			t.Fatalf("expected linux-omarchy-efi-signed hint in preflight error, got:\n%s", h.stderr.String())
		}

		origRunCmd := h.cfg.RunCmd
		h.cfg.RunCmd = func(name string, args ...string) ([]byte, []byte, error) {
			if name == "sbverify" && len(args) == 2 && args[0] == "--list" && filepath.Base(args[1]) == "vmlinuz" {
				return nil, []byte("Can't load image: not a PE file"), errors.New("exit status 1")
			}
			return origRunCmd(name, args...)
		}
		h.stderr.Reset()
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when sbverify cannot parse raw aarch64 vmlinuz")
		}
		if !strings.Contains(h.stderr.String(), "linux-omarchy-efi-signed") {
			t.Fatalf("expected linux-omarchy-efi-signed hint when sbverify fails to parse raw vmlinuz, got:\n%s", h.stderr.String())
		}
	})

	t.Run("x86_64_ignores_stray_vmlinuz_efi_signed", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz"), []byte("UNSIGNED-X64\n"), 0o644)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz.efi.signed"), []byte("SIGNED-BY-OMARCHY-CA\n"), 0o644)
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("x86_64 must ignore stray vmlinuz.efi.signed and fail closed on unsigned vmlinuz")
		}
	})

	t.Run("unsupported_arch_fails_closed_in_status_and_sbctl", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.Arch = "riscv64"
		writeFile(t, h.cfg.SBCTLFilesJSON, []byte(`{"/boot/EFI/BOOT/BOOTRISCV64.EFI":{}}`), 0o644)
		if _, err := sbctlTrackedOmarchyPaths(h.cfg); err == nil {
			t.Fatalf("expected error from sbctlTrackedOmarchyPaths on unsupported arch")
		}
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure on unsupported arch")
		}
		if !strings.Contains(h.stdout.String(), "unsupported architecture") {
			t.Fatalf("expected unsupported architecture detail in status output:\n%s", h.stdout.String())
		}
	})
}

func TestSplitXBOOTLDRLayout(t *testing.T) {
	newSplitHarness := func(t *testing.T) (*testHarness, string, string) {
		t.Helper()
		h := newTestHarness(t)
		esp := filepath.Join(h.root, "efi")
		boot := filepath.Join(h.root, "xbootldr")
		h.cfg.ESPDir = ""
		h.bootPartOut = esp + "\t" + boot + "\n"

		// Loader lives on ESP (/efi); Type 1 kernel, initrd, and entry live on XBOOTLDR (/boot).
		writeFile(t, filepath.Join(esp, "EFI", "systemd", "systemd-bootx64.efi"), []byte("SIGNED-BY-OMARCHY-CA loader\n"), 0o644)
		writeFile(t, filepath.Join(esp, "EFI", "Microsoft", "Boot", "bootmgfw.efi"), []byte("win\n"), 0o644)
		writeFile(t, filepath.Join(boot, "omarchy-01234567", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\n"), 0o644)
		writeFile(t, filepath.Join(boot, "omarchy-01234567", "live", "initramfs.img"), []byte("initramfs\n"), 0o644)
		writeFile(t, filepath.Join(boot, "loader", "entries", "omarchy-01234567-live.conf"),
			[]byte("title Omarchy\nlinux /omarchy-01234567/live/vmlinuz\ninitrd /omarchy-01234567/live/initramfs.img\noptions root=UUID=1 rw lockdown=integrity iommu.passthrough=0 sysctl.kernel.kexec_load_disabled=1\n"), 0o644)
		return h, esp, boot
	}

	t.Run("status_all_15_pass_on_split_layout", func(t *testing.T) {
		h, esp, boot := newSplitHarness(t)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "state"), []byte("phase=active\nsecure_boot=enabled\n"), 0o644)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
		writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
		writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID), buildX509ESLVar(h.ca.der), 0o644)

		if rc := run([]string{"status"}, h.cfg); rc != 0 {
			t.Fatalf("expected status 0 on split XBOOTLDR layout, got %d:\n%s", rc, h.stdout.String())
		}
		out := h.stdout.String()
		if !strings.Contains(out, filepath.Join(esp, "EFI", "systemd", "systemd-bootx64.efi")) {
			t.Fatalf("expected ESP loader path under %s:\n%s", esp, out)
		}
		if !strings.Contains(out, filepath.Join(boot, "omarchy-01234567", "live", "vmlinuz")) {
			t.Fatalf("expected BOOT kernel path under %s:\n%s", boot, out)
		}
	})

	t.Run("sbctl_tracks_xbootldr_kernel_and_ignores_split_fallback", func(t *testing.T) {
		h, esp, boot := newSplitHarness(t)
		// Remove EFI/Microsoft so this test exercises the split-layout guard independently.
		_ = os.RemoveAll(filepath.Join(esp, "EFI", "Microsoft"))
		bootKernel := filepath.Join(boot, "omarchy-01234567", "live", "vmlinuz")
		espLoader := filepath.Join(esp, "EFI", "systemd", "systemd-bootx64.efi")
		espFallback := filepath.Join(esp, "EFI", "BOOT", "BOOTX64.EFI")
		writeFile(t, espFallback, []byte("systemd-boot binary\n"), 0o644)

		raw, _ := json.Marshal(map[string]sbctlFileEntry{
			bootKernel:  {File: bootKernel, OutputFile: bootKernel},
			espLoader:   {File: espLoader, OutputFile: espLoader},
			espFallback: {File: espFallback, OutputFile: espFallback},
		})
		writeFile(t, h.cfg.SBCTLFilesJSON, raw, 0o644)

		tracked, err := sbctlTrackedOmarchyPaths(h.cfg)
		if err != nil {
			t.Fatalf("sbctlTrackedOmarchyPaths error: %v", err)
		}
		if !slices.Contains(tracked, bootKernel) || !slices.Contains(tracked, espLoader) {
			t.Fatalf("expected boot kernel and ESP loader tracked, got %v", tracked)
		}
		if slices.Contains(tracked, espFallback) {
			t.Fatalf("must not treat fallback loader as ours on split XBOOTLDR layout: %v", tracked)
		}
	})

	t.Run("sbctl_ignores_fallback_beside_windows_on_single_esp", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, filepath.Join(h.cfg.ESPDir, "EFI", "Microsoft", "Boot", "bootmgfw.efi"), []byte("win\n"), 0o644)
		espFallback := filepath.Join(h.cfg.ESPDir, "EFI", "BOOT", "BOOTX64.EFI")
		writeFile(t, espFallback, []byte("systemd-boot binary\n"), 0o644)

		raw, _ := json.Marshal(map[string]sbctlFileEntry{
			espFallback: {File: espFallback, OutputFile: espFallback},
		})
		writeFile(t, h.cfg.SBCTLFilesJSON, raw, 0o644)

		tracked, err := sbctlTrackedOmarchyPaths(h.cfg)
		if err != nil {
			t.Fatalf("sbctlTrackedOmarchyPaths error: %v", err)
		}
		if slices.Contains(tracked, espFallback) {
			t.Fatalf("must not treat fallback loader as ours beside EFI/Microsoft: %v", tracked)
		}
	})

	t.Run("omarchy_boot_partitions_refusal_fails_closed", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.ESPDir = ""
		h.bootPartErr = errors.New("/boot is not mounted")

		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when omarchy-boot-partitions refuses")
		}
		if !strings.Contains(h.stderr.String(), "/boot is not mounted") {
			t.Fatalf("expected omarchy-boot-partitions error in stderr, got %q", h.stderr.String())
		}

		h.stdout.Reset()
		if rc := run([]string{"status"}, h.cfg); rc == 0 {
			t.Fatalf("expected status failure when omarchy-boot-partitions refuses")
		}
		if !strings.Contains(h.stdout.String(), "FAIL  ESP loader") || !strings.Contains(h.stdout.String(), "FAIL  ESP kernel") {
			t.Fatalf("expected FAIL ESP loader and ESP kernel in:\n%s", h.stdout.String())
		}
	})

	t.Run("omarchy_boot_partitions_multiline_output_fails_closed", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.ESPDir = ""
		h.bootPartOut = "/efi\t/boot\nextra\n"
		if _, _, err := h.cfg.bootPartitions(); err == nil {
			t.Fatalf("expected error on multi-line omarchy-boot-partitions output")
		}
	})

	t.Run("omarchy_boot_partitions_missing_fails_closed", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.ESPDir = ""
		h.missingBin["omarchy-boot-partitions"] = true
		if _, _, err := h.cfg.bootPartitions(); err == nil {
			t.Fatalf("expected error when omarchy-boot-partitions is missing")
		}
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure when omarchy-boot-partitions is missing")
		}
	})
}

func enterAuditMode(t *testing.T, h *testHarness) {
	t.Helper()
	// Firmware that cannot reach Setup Mode: keys cleared, SetupMode absent.
	for _, v := range []struct{ name, guid string }{
		{"SetupMode", efiGlobalGUID},
		{"PK", efiGlobalGUID},
		{"KEK", efiGlobalGUID},
		{"db", efiSecDBGUID},
		{"dbx", efiSecDBGUID},
	} {
		_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, v.name+"-"+v.guid))
	}
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "AuditMode", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 0)
}

func TestFirmwareKeyWriteMode(t *testing.T) {
	h := newTestHarness(t)

	if mode, err := firmwareKeyWriteMode(h.cfg); err != nil || mode != keyWriteSetup {
		t.Fatalf("SetupMode=1: mode=%v err=%v, want keyWriteSetup", mode, err)
	}

	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	if mode, err := firmwareKeyWriteMode(h.cfg); err != nil || mode != keyWriteUser {
		t.Fatalf("SetupMode=0: mode=%v err=%v, want keyWriteUser", mode, err)
	}

	enterAuditMode(t, h)
	if mode, err := firmwareKeyWriteMode(h.cfg); err != nil || mode != keyWriteAudit {
		t.Fatalf("Audit Mode: mode=%v err=%v, want keyWriteAudit", mode, err)
	}

	// A real Platform Key means the firmware is not writable without auth.
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID), buildX509ESLVar(h.ca.der), 0o644)
	if _, err := firmwareKeyWriteMode(h.cfg); err == nil {
		t.Fatal("PK present: want error")
	}

	// Secure Boot on with no PK is not a safe Audit Mode fallback.
	_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID))
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 1)
	if _, err := firmwareKeyWriteMode(h.cfg); err == nil {
		t.Fatal("SecureBoot=1: want error")
	}

	// Any PK stat error other than ENOENT is an unknown state, not "no PK".
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 0)
	loop := filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID)
	if err := os.Symlink(filepath.Base(loop), loop); err != nil {
		t.Fatal(err)
	}
	if _, err := firmwareKeyWriteMode(h.cfg); err == nil {
		t.Fatal("PK stat error: want error")
	}
}

func TestEnableInAuditMode(t *testing.T) {
	h := newTestHarness(t)
	enterAuditMode(t, h)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("enable rc=%d\nstdout:\n%s\nstderr:\n%s", rc, h.stdout.String(), h.stderr.String())
	}
	if got := stateGet(h.cfg, "secure_boot"); got != "enabled" {
		t.Fatalf("secure_boot=%q, want enabled", got)
	}
	if !pkEnrolled(h.cfg) {
		t.Fatal("PK was not enrolled")
	}
	kekRaw, err := readSystemFile(filepath.Join(h.cfg.EFIVarsDir, "KEK-"+efiGlobalGUID))
	if err != nil {
		t.Fatalf("read KEK: %v", err)
	}
	if certs, err := parseESLCerts(kekRaw); err != nil || len(certs) == 0 {
		t.Fatalf("KEK was not enrolled as a certificate list: certs=%d err=%v", len(certs), err)
	}
	ca, _, err := verifyCA(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := caInDB(h.cfg, ca)
	if err != nil || !ok {
		t.Fatalf("CA not in db: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); err != nil {
		t.Fatalf("pending reboot marker missing: %v", err)
	}
}

func TestEnableRepeatAfterAuditEnrollment(t *testing.T) {
	h := newTestHarness(t)
	enterAuditMode(t, h)

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("first enable failed: %s", h.stderr.String())
	}
	h.stdout.Reset()
	h.stderr.Reset()

	// Audit firmware still hides SetupMode and now has a PK. A repeat enable
	// must finish the idempotent entries/guard without touching the keys.
	if rc := run([]string{"enable", "--yes"}, h.cfg); rc != 0 {
		t.Fatalf("repeat enable failed: %s", h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "already enrolled") {
		t.Fatalf("repeat enable did not report the enrolled CA:\n%s", h.stdout.String())
	}
	if !pkEnrolled(h.cfg) {
		t.Fatal("PK disappeared after repeat enable")
	}
}

func TestWriteEFIAuthAttributes(t *testing.T) {
	h := newTestHarness(t)
	h.cfg.EFIVarsDir = t.TempDir()
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	if err := writeEFIAuth(h.cfg, "PK", efiGlobalGUID, payload); err != nil {
		t.Fatal(err)
	}
	raw, err := readSystemFile(filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(raw[:4]); got != efiVarAuthAttributes {
		t.Fatalf("attributes=0x%x, want 0x%x", got, efiVarAuthAttributes)
	}
	if !bytes.Equal(raw[4:], payload) {
		t.Fatalf("payload=%x, want %x", raw[4:], payload)
	}
}

func TestAuditFailureKeepsPendingRebootMarkerWhenPKPresent(t *testing.T) {
	h := newTestHarness(t)
	marker := filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")
	_ = os.Remove(filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID))

	writeFile(t, marker, []byte("boot-id\n"), 0o600)
	removePendingRebootUnlessPKEnrolled(h.cfg)
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker must be removed when no PK was written, err=%v", err)
	}

	writeFile(t, marker, []byte("boot-id\n"), 0o600)
	writeFile(t, filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID), buildX509ESLVar(h.ca.der), 0o644)
	removePendingRebootUnlessPKEnrolled(h.cfg)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker must be kept when a PK was written, err=%v", err)
	}
}

func TestAuditExportWithoutCAStopsBeforePK(t *testing.T) {
	h := newTestHarness(t)
	enterAuditMode(t, h)
	h.auditExportBadDB = true

	if rc := run([]string{"enable", "--yes"}, h.cfg); rc == 0 {
		t.Fatal("expected enable failure when the exported db lacks the Omarchy CA")
	}
	if present, err := pkPresent(h.cfg); err != nil || present {
		t.Fatalf("PK must not be written before db is verified: present=%v err=%v", present, err)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.StoreDir, ".secure-boot-pending-reboot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending reboot marker must be removed when no PK was written, err=%v", err)
	}
}

func TestFirmwareKeyWriteModeExplicitAuditWithSetupModeZero(t *testing.T) {
	h := newTestHarness(t)
	h.cfg.EFIVarsDir = t.TempDir()
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SetupMode", 0)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "AuditMode", 1)
	writeEFIVarByte(t, h.cfg.EFIVarsDir, "SecureBoot", 0)

	mode, err := firmwareKeyWriteMode(h.cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mode != keyWriteAudit {
		t.Fatalf("got mode %v, want keyWriteAudit", mode)
	}

	// With PK present, SetupMode=0 must stay User Mode even if AuditMode=1.
	if err := os.WriteFile(filepath.Join(h.cfg.EFIVarsDir, "PK-"+efiGlobalGUID), []byte{0x27, 0, 0, 0, 1}, 0o600); err != nil {
		t.Fatal(err)
	}
	mode, err = firmwareKeyWriteMode(h.cfg)
	if err != nil {
		t.Fatalf("unexpected error with PK: %v", err)
	}
	if mode != keyWriteUser {
		t.Fatalf("got mode %v with PK present, want keyWriteUser", mode)
	}
}

func TestWriteEFIAuthOverwritesExistingVariable(t *testing.T) {
	h := newTestHarness(t)
	h.cfg.EFIVarsDir = t.TempDir()
	path := filepath.Join(h.cfg.EFIVarsDir, "db-"+efiSecDBGUID)
	if err := os.WriteFile(path, []byte{0x27, 0, 0, 0, 0xaa}, 0o600); err != nil {
		t.Fatal(err)
	}

	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	if err := writeEFIAuth(h.cfg, "db", efiSecDBGUID, payload); err != nil {
		t.Fatalf("writeEFIAuth on existing file failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back failed: %v", err)
	}
	want := append([]byte{0x27, 0, 0, 0}, payload...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestClearEFIVarImmutableWith(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db-"+efiSecDBGUID)
	if err := os.WriteFile(path, []byte{0x27, 0, 0, 0, 1}, 0o600); err != nil {
		t.Fatal(err)
	}

	// Immutable bit present: clears only FS_IMMUTABLE_FL and restores full original flags.
	var calls []struct {
		req uintptr
		val int32
	}
	const initial int32 = fsImmutableFL | 0x80000
	restore, err := clearEFIVarImmutableWith(path, func(_, req uintptr, val *int32) syscall.Errno {
		if req == fsIOCGetFlags {
			*val = initial
			return 0
		}
		calls = append(calls, struct {
			req uintptr
			val int32
		}{req, *val})
		return 0
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 1 || calls[0].req != fsIOCSetFlags || calls[0].val != 0x80000 {
		t.Fatalf("unexpected clear ioctl calls: %+v", calls)
	}
	restore()
	if len(calls) != 2 || calls[1].req != fsIOCSetFlags || calls[1].val != initial {
		t.Fatalf("unexpected restore ioctl calls: %+v", calls)
	}

	// Non-efivarfs ENOTTY is ignored cleanly.
	restore, err = clearEFIVarImmutableWith(path, func(_, _ uintptr, _ *int32) syscall.Errno {
		return syscall.ENOTTY
	})
	if err != nil {
		t.Fatalf("ENOTTY should be ignored, got: %v", err)
	}
	restore()

	// Real ioctl failure (EPERM) fails closed.
	_, err = clearEFIVarImmutableWith(path, func(_, _ uintptr, _ *int32) syscall.Errno {
		return syscall.EPERM
	})
	if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected EPERM, got: %v", err)
	}
}

func TestGuardSBCTL(t *testing.T) {
	t.Run("installs_and_is_idempotent", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		guard := filepath.Join(h.cfg.InitcpioPostDir, "sbctl")

		if rc := run([]string{"guard-sbctl"}, h.cfg); rc != 0 {
			t.Fatalf("guard-sbctl failed: rc=%d stderr=%s", rc, h.stderr.String())
		}
		data, err := os.ReadFile(guard)
		if err != nil {
			t.Fatalf("guard missing after guard-sbctl: %v", err)
		}
		if !strings.Contains(string(data), sbctlPostGuardMarker) {
			t.Fatalf("guard missing marker:\n%s", string(data))
		}
		if !strings.Contains(h.stdout.String(), "Installed") {
			t.Fatalf("unexpected stdout: %q", h.stdout.String())
		}

		beforeInfo, err := os.Stat(guard)
		if err != nil {
			t.Fatalf("stat guard before repeat: %v", err)
		}
		h.stdout.Reset()
		if rc := run([]string{"guard-sbctl"}, h.cfg); rc != 0 {
			t.Fatalf("repeat guard-sbctl failed: rc=%d stderr=%s", rc, h.stderr.String())
		}
		if !strings.Contains(h.stdout.String(), "already guarded") {
			t.Fatalf("expected idempotent message, got %q", h.stdout.String())
		}
		afterInfo, err := os.Stat(guard)
		if err != nil {
			t.Fatalf("stat guard after repeat: %v", err)
		}
		if !os.SameFile(beforeInfo, afterInfo) {
			t.Fatalf("repeat guard-sbctl rewrote an already matching guard file")
		}
	})

	t.Run("noop_when_usr_hook_missing", func(t *testing.T) {
		h := newTestHarness(t)
		if rc := run([]string{"guard-sbctl"}, h.cfg); rc != 0 {
			t.Fatalf("guard-sbctl without usr hook failed: rc=%d stderr=%s", rc, h.stderr.String())
		}
		if !strings.Contains(h.stdout.String(), "not installed") {
			t.Fatalf("unexpected stdout: %q", h.stdout.String())
		}
		if _, err := os.Stat(filepath.Join(h.cfg.InitcpioPostDir, "sbctl")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("must not create guard when usr hook missing, err=%v", err)
		}
	})

	t.Run("refuses_custom_hook", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		guard := filepath.Join(h.cfg.InitcpioPostDir, "sbctl")
		custom := "#!/usr/bin/bash\n# user custom hook\n"
		writeFile(t, guard, []byte(custom), 0o755)

		if rc := run([]string{"guard-sbctl"}, h.cfg); rc == 0 {
			t.Fatalf("expected guard-sbctl refusal on custom hook")
		}
		if !strings.Contains(h.stderr.String(), "refusing to overwrite custom") {
			t.Fatalf("unexpected stderr: %q", h.stderr.String())
		}
		if got, _ := os.ReadFile(guard); string(got) != custom {
			t.Fatalf("custom hook was modified")
		}
		h.stdout.Reset()
		_ = run([]string{"status"}, h.cfg)
		if strings.Contains(h.stdout.String(), "guard-sbctl") {
			t.Fatalf("status must not suggest guard-sbctl when custom hook exists:\n%s", h.stdout.String())
		}
		if !strings.Contains(h.stdout.String(), "refusing to overwrite custom") {
			t.Fatalf("status should report custom hook:\n%s", h.stdout.String())
		}
	})

	t.Run("restores_non_executable_managed_guard", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		guard := filepath.Join(h.cfg.InitcpioPostDir, "sbctl")
		writeFile(t, guard, []byte("#!/usr/bin/bash\n"+sbctlPostGuardMarker+"\n"), 0o644)

		if rc := run([]string{"guard-sbctl"}, h.cfg); rc != 0 {
			t.Fatalf("guard-sbctl failed on non-exec managed guard: rc=%d stderr=%s", rc, h.stderr.String())
		}
		info, err := os.Stat(guard)
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected executable 0755 guard, info=%v err=%v", info, err)
		}
	})
}

func TestPreflightExtraSignatureGuidesGuardSBCTL(t *testing.T) {
	t.Run("unguarded_usr_hook_instructs_guard_sbctl_first", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)

		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure on extra signature")
		}
		stderr := h.stderr.String()
		if !strings.Contains(stderr, "sudo omarchy-boot-secure guard-sbctl") {
			t.Fatalf("expected guard-sbctl recovery hint when hook is unguarded, got:\n%s", stderr)
		}
	})

	t.Run("already_guarded_omits_guard_sbctl_step", func(t *testing.T) {
		h := newTestHarness(t)
		writeFile(t, h.cfg.UsrSBCTLPost, []byte("#!/usr/bin/bash\nexit 0\n"), 0o755)
		if _, err := installSBCTLPostGuard(h.cfg); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(h.cfg.StoreDir, "images", "live", "vmlinuz"), []byte("SIGNED-BY-OMARCHY-CA\nRESIGNED-BY-SBCTL\n"), 0o644)

		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure on extra signature")
		}
		stderr := h.stderr.String()
		if strings.Contains(stderr, "guard-sbctl") {
			t.Fatalf("must not mention guard-sbctl when hook is already guarded, got:\n%s", stderr)
		}
	})
}

func TestCheckHardwareZBookNeedsSleepFix(t *testing.T) {
	kernels := []struct {
		kver string
		want bool
	}{
		{"7.3.10-5-omarchy", false},
		{"7.3.9-7-omarchy", false},
		{"7.3.10-6-omarchy", true},
		{"7.3.10-10-omarchy", true},
		{"7.3.10-6-omarchy-eevdf", true},
		{"7.3.10-6-omarchy-muqss", true},
		{"7.4.0-1-omarchy-eevdf", true},
		{"7.3.10-6-custom-omarchy", false},
		{"7.3.10-6-omarchyfoo", false},
		{"7.3.10-6-omarchy-bore", false},
		{"7.4.-1-0-omarchy", false},
		{" 7.3.10-6-omarchy", false},
		{"+7.3.10-6-omarchy", false},
		{"7.4.1-arch1-1", false},
		{"6.18.66-1-lts", false},
		{"", false},
	}
	for _, tc := range kernels {
		t.Run("kernel/"+tc.kver, func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.KernelRelease = func() string { return tc.kver }
			dmiDir := filepath.Join(h.cfg.SysDir, "class", "dmi", "id")
			writeFile(t, filepath.Join(dmiDir, "sys_vendor"), []byte("HP\n"), 0o644)
			writeFile(t, filepath.Join(dmiDir, "product_name"), []byte("HP ZBook Ultra G3a 16 inch Mobile Workstation PC\n"), 0o644)
			writeFile(t, filepath.Join(dmiDir, "board_name"), []byte("8F6D\n"), 0o644)
			got := run([]string{"--check-hardware"}, h.cfg) == 0
			if got != tc.want {
				t.Fatalf("kernel %q: supported = %v, want %v: %s", tc.kver, got, tc.want, h.stderr.String())
			}
			if !tc.want && !strings.Contains(h.stderr.String(), "needs linux-omarchy 7.3.10-6 or newer") {
				t.Fatalf("kernel %q: unexpected stderr: %s", tc.kver, h.stderr.String())
			}
		})
	}

	dmiCases := []struct {
		name   string
		vendor string
		prod   string
		family string
		board  string
	}{
		{"missing_board_name", "HP", "HP ZBook Ultra G3a 16 inch Mobile Workstation PC", "", ""},
		{"different_board_name", "HP", "HP ZBook Ultra G3a 16 inch Mobile Workstation PC", "", "8F6E"},
		{"lowercase_board_name", "HP", "HP ZBook Ultra G3a 16 inch Mobile Workstation PC", "", "8f6d"},
		{"wrong_vendor", "Dell Inc.", "HP ZBook Ultra G3a 16 inch Mobile Workstation PC", "", "8F6D"},
		{"short_product_name", "HP", "HP ZBook Ultra G3a 16", "", "8F6D"},
		{"product_family_only", "HP", "Other", "ZBook Ultra G3a 16", "8F6D"},
	}
	for _, tc := range dmiCases {
		t.Run("dmi/"+tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.KernelRelease = func() string { return "7.3.10-6-omarchy" }
			dmiDir := filepath.Join(h.cfg.SysDir, "class", "dmi", "id")
			writeFile(t, filepath.Join(dmiDir, "sys_vendor"), []byte(tc.vendor+"\n"), 0o644)
			writeFile(t, filepath.Join(dmiDir, "product_name"), []byte(tc.prod+"\n"), 0o644)
			if tc.family != "" {
				writeFile(t, filepath.Join(dmiDir, "product_family"), []byte(tc.family+"\n"), 0o644)
			}
			if tc.board != "" {
				writeFile(t, filepath.Join(dmiDir, "board_name"), []byte(tc.board+"\n"), 0o644)
			}
			if rc := run([]string{"--check-hardware"}, h.cfg); rc == 0 {
				t.Fatalf("%s: expected refusal, got exit 0", tc.name)
			}
			if !strings.Contains(h.stderr.String(), "requires IOMMU passthrough") {
				t.Fatalf("%s: expected passthrough refusal, got: %s", tc.name, h.stderr.String())
			}
		})
	}
}

func TestCheckHardware(t *testing.T) {
	t.Run("limine_non_root_passes_without_systemd_boot_artifacts", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.Euid = func() int { return 1000 }
		h.backend = "limine"
		if err := os.RemoveAll(h.cfg.StoreDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(h.cfg.SignedLoader); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(h.cfg.CADER); err != nil {
			t.Fatal(err)
		}
		for _, bin := range []string{"sbctl", "sbverify", "efibootmgr", "omarchy-boot-sync", "omarchy-boot-partitions"} {
			h.missingBin[bin] = true
		}

		if rc := run([]string{"--check-hardware"}, h.cfg); rc != 0 {
			t.Fatalf("--check-hardware failed on eligible Limine machine (rc=%d): %s", rc, h.stderr.String())
		}
		if h.stdout.Len() != 0 || h.stderr.Len() != 0 {
			t.Fatalf("expected silent pass, stdout=%q stderr=%q", h.stdout.String(), h.stderr.String())
		}
	})

	t.Run("x86_acpi_dmar_and_ivrs_pass_without_iommu_groups", func(t *testing.T) {
		for _, table := range []string{"DMAR", "DMAR1", "DMAR2", "IVRS", "IVRS1"} {
			t.Run(table, func(t *testing.T) {
				h := newTestHarness(t)
				h.cfg.Euid = func() int { return 1000 }
				h.backend = "limine"
				if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
					t.Fatal(err)
				}
				tablePath := filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", table)
				writeFile(t, tablePath, []byte{}, 0o000)
				t.Cleanup(func() { _ = os.Chmod(tablePath, 0o644) })
				if rc := run([]string{"--check-hardware"}, h.cfg); rc != 0 {
					t.Fatalf("--check-hardware failed with ACPI %s (rc=%d): %s", table, rc, h.stderr.String())
				}
			})
		}
		for _, bogus := range []string{"DMAR0", "DMAR1000", "DMARX", "IVRS.bak"} {
			t.Run("reject_"+bogus, func(t *testing.T) {
				h := newTestHarness(t)
				h.cfg.Euid = func() int { return 1000 }
				h.backend = "limine"
				if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", bogus), []byte{}, 0o644)
				if rc := run([]string{"--check-hardware"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check-hardware to reject non-table %s", bogus)
				}
			})
		}
		t.Run("unreadable_tables_dir_reports_permission_error", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root bypasses 0000 directory permissions")
			}
			h := newTestHarness(t)
			h.cfg.Euid = func() int { return 1000 }
			h.backend = "limine"
			if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
				t.Fatal(err)
			}
			tablesDir := filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables")
			writeFile(t, filepath.Join(tablesDir, "DMAR1"), []byte{}, 0o400)
			if err := os.Chmod(tablesDir, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(tablesDir, 0o755) })
			if rc := run([]string{"--check-hardware"}, h.cfg); rc != 1 {
				t.Fatalf("expected rc=1 for unreadable ACPI tables dir, got %d", rc)
			}
			got := h.stderr.String()
			if !strings.Contains(got, "run as root") || strings.Contains(got, "not enabled in firmware") {
				t.Fatalf("unexpected error for unreadable ACPI tables dir: %q", got)
			}
		})
	})

	t.Run("aarch64_acpi_iort", func(t *testing.T) {
		iortWith := func(nodeType byte) []byte {
			buf := make([]byte, iortHeaderSize+iortNodeHdrSize)
			copy(buf[0:4], "IORT")
			binary.LittleEndian.PutUint32(buf[4:8], uint32(len(buf)))
			binary.LittleEndian.PutUint32(buf[36:40], 1)
			binary.LittleEndian.PutUint32(buf[40:44], iortHeaderSize)
			buf[iortHeaderSize] = nodeType
			binary.LittleEndian.PutUint16(buf[iortHeaderSize+1:iortHeaderSize+3], iortNodeHdrSize)
			return buf
		}

		t.Run("smmu_passes", func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.Arch = ArchAArch64
			h.backend = "limine"
			if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT"), iortWith(iortNodeSMMUV3), 0o644)
			if rc := run([]string{"--check-hardware"}, h.cfg); rc != 0 {
				t.Fatalf("--check-hardware failed with valid IORT SMMUv3 (rc=%d): %s", rc, h.stderr.String())
			}
		})

		t.Run("numbered_iort_smmu_passes", func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.Arch = ArchAArch64
			h.backend = "limine"
			if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT1"), iortWith(2), 0o644)
			writeFile(t, filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT2"), iortWith(iortNodeSMMUV3), 0o644)
			if rc := run([]string{"--check-hardware"}, h.cfg); rc != 0 {
				t.Fatalf("--check-hardware failed with numbered IORT1/IORT2 (rc=%d): %s", rc, h.stderr.String())
			}
		})

		t.Run("unreadable_iort_reports_permission_error", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root bypasses 0000 file permissions")
			}
			h := newTestHarness(t)
			h.cfg.Arch = ArchAArch64
			h.cfg.Euid = func() int { return 1000 }
			h.backend = "limine"
			if err := os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")); err != nil {
				t.Fatal(err)
			}
			iortPath := filepath.Join(h.cfg.SysDir, "firmware", "acpi", "tables", "IORT")
			writeFile(t, iortPath, iortWith(iortNodeSMMUV3), 0o000)
			t.Cleanup(func() { _ = os.Chmod(iortPath, 0o644) })

			if rc := run([]string{"--check-hardware"}, h.cfg); rc != 1 {
				t.Fatalf("expected rc=1 for unreadable IORT, got %d", rc)
			}
			got := h.stderr.String()
			if !strings.Contains(got, "run as root") {
				t.Fatalf("expected root permission hint for unreadable IORT, got %q", got)
			}
			if strings.Contains(got, "not enabled in firmware") {
				t.Fatalf("unreadable IORT must not falsely claim IOMMU is disabled in firmware: %q", got)
			}
		})
	})

	t.Run("unreadable_dkms_dir_fails_closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses 0000 directory permissions")
		}
		h := newTestHarness(t)
		h.cfg.Euid = func() int { return 1000 }
		h.backend = "limine"
		modDir := filepath.Join(h.cfg.DKMSDir, "custom-mod")
		if err := os.MkdirAll(filepath.Join(modDir, "1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(modDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(modDir, 0o755) })

		if rc := run([]string{"--check-hardware"}, h.cfg); rc != 1 {
			t.Fatalf("expected rc=1 for unreadable DKMS subdir, got %d", rc)
		}
		if !strings.Contains(h.stderr.String(), "could not inspect "+modDir) {
			t.Fatalf("expected DKMS dir inspection error, got %q", h.stderr.String())
		}
	})

	cases := []struct {
		name   string
		mutate func(*testHarness)
		want   string
	}{
		{"bios_mode", func(h *testHarness) { _ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "firmware", "efi")) }, "BIOS mode"},
		{"apple_mac", func(h *testHarness) {
			writeFile(t, filepath.Join(h.cfg.SysDir, "class", "dmi", "id", "sys_vendor"), []byte("Apple Inc.\n"), 0o644)
		}, "Intel and T2 Macs"},
		{"no_tpm", func(h *testHarness) { _ = os.Remove(filepath.Join(h.cfg.DevDir, "tpmrm0")) }, "No TPM 2.0"},
		{"tpm_missing_pcr_bank", func(h *testHarness) {
			_ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0", "pcr-sha256"))
		}, "no active SHA-256 or SHA-1 PCR bank"},
		{"no_iommu", func(h *testHarness) { _ = os.RemoveAll(filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups")) }, "IOMMU"},
		{"dkms_status_module", func(h *testHarness) {
			h.dkmsOut = "custom-mod/1.0, 7.3.6-6-omarchy, x86_64: built\n"
		}, "custom-mod/1.0"},
		{"dkms_status_error", func(h *testHarness) {
			h.dkmsErr = errors.New("dkms broken")
		}, "could not inspect DKMS status"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.Euid = func() int { return 1000 }
			h.backend = "limine"
			tc.mutate(h)
			if rc := run([]string{"--check-hardware"}, h.cfg); rc != 1 {
				t.Fatalf("expected --check-hardware rc=1 for %s, got %d (stderr=%q)", tc.name, rc, h.stderr.String())
			}
			if !strings.Contains(h.stderr.String(), tc.want) {
				t.Fatalf("stderr %q does not contain %q", h.stderr.String(), tc.want)
			}
		})
	}

	t.Run("tpm_sha1_only_bank_passes", func(t *testing.T) {
		h := newTestHarness(t)
		h.cfg.Euid = func() int { return 1000 }
		h.backend = "limine"
		tpmDir := filepath.Join(h.cfg.SysDir, "class", "tpm", "tpm0")
		if err := os.Rename(filepath.Join(tpmDir, "pcr-sha256"), filepath.Join(tpmDir, "pcr-sha1")); err != nil {
			t.Fatal(err)
		}
		if rc := run([]string{"--check-hardware"}, h.cfg); rc != 0 {
			t.Fatalf("expected --check-hardware rc=0 with SHA-1-only TPM 2.0, got %d (stderr=%q)", rc, h.stderr.String())
		}
	})
}

func TestPreflightDKMSSwapHints(t *testing.T) {
	t.Run("x86_64_known_packages", func(t *testing.T) {
		cases := []struct {
			name   string
			pacman string
			want   string
		}{
			{
				name:   "nvidia_open",
				pacman: "linux-omarchy\nnvidia-open-dkms\n",
				want:   "Replace nvidia-open-dkms with: sudo pacman -S linux-omarchy-nvidia-open\n",
			},
			{
				name:   "nvidia_580xx",
				pacman: "linux-omarchy\nnvidia-580xx-dkms\n",
				want:   "Replace nvidia-580xx-dkms with: sudo pacman -S linux-omarchy-nvidia-580xx\n",
			},
			{
				name:   "intel_ipu7",
				pacman: "linux-omarchy\nintel-ipu7-drivers-dkms\n",
				want:   "Replace intel-ipu7-drivers-dkms with: sudo pacman -S linux-omarchy-ipu7 && sudo pacman -Rns intel-ipu7-drivers-dkms\n",
			},
			{
				name:   "v4l2loopback",
				pacman: "linux-omarchy\nv4l2loopback-dkms\n",
				want:   "Replace v4l2loopback-dkms with: sudo pacman -S linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n",
			},
			{
				name:   "openrazer",
				pacman: "linux-omarchy\nopenrazer-driver-dkms\n",
				want:   "Replace openrazer-driver-dkms with: sudo pacman -S linux-omarchy-openrazer openrazer-driver\n",
			},
			{
				name:   "xpadneo",
				pacman: "linux-omarchy\nxpadneo-dkms\n",
				want:   "Replace xpadneo-dkms with: sudo pacman -S linux-omarchy-xpadneo xpadneo\n",
			},
			{
				name:   "combined_non_conflicting",
				pacman: "linux-omarchy\nv4l2loopback-dkms\nintel-ipu7-drivers-dkms\n",
				want:   "Replace intel-ipu7-drivers-dkms, v4l2loopback-dkms with: sudo pacman -S linux-omarchy-ipu7 linux-omarchy-v4l2loopback && sudo pacman -Rns intel-ipu7-drivers-dkms v4l2loopback-dkms\n",
			},
			{
				name:   "mixed_known_and_unknown",
				pacman: "linux-omarchy\nv4l2loopback-dkms\nnvidia-open-dkms\nbroadcom-wl-dkms\n",
				want:   "Replace nvidia-open-dkms, v4l2loopback-dkms with: sudo pacman -S linux-omarchy-nvidia-open linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newTestHarness(t)
				h.pacmanOut = tc.pacman
				if rc := run([]string{"--check"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check failure for %s", tc.name)
				}
				got := h.stderr.String()
				if !strings.Contains(got, tc.want) {
					t.Fatalf("stderr:\n%s\ndoes not contain:\n%s", got, tc.want)
				}
			})
		}
	})

	t.Run("aarch64_supported_and_unsupported_packages", func(t *testing.T) {
		for _, tc := range []struct {
			pkg  string
			want string
		}{
			{"nvidia-open-dkms", "Replace nvidia-open-dkms with: sudo pacman -S linux-omarchy-nvidia-open\n"},
			{"v4l2loopback-dkms", "Replace v4l2loopback-dkms with: sudo pacman -S linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n"},
			{"xpadneo-dkms", "Replace xpadneo-dkms with: sudo pacman -S linux-omarchy-xpadneo xpadneo\n"},
		} {
			t.Run(tc.pkg, func(t *testing.T) {
				h := newTestHarness(t)
				h.cfg.Arch = ArchAArch64
				h.pacmanOut = "linux-omarchy\n" + tc.pkg + "\n"
				if rc := run([]string{"--check"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check failure for %s", tc.pkg)
				}
				if got := h.stderr.String(); !strings.Contains(got, tc.want) {
					t.Fatalf("stderr:\n%s\ndoes not contain:\n%s", got, tc.want)
				}
			})
		}

		for _, pkg := range []string{"nvidia-580xx-dkms", "intel-ipu7-drivers-dkms", "openrazer-driver-dkms"} {
			t.Run("no_hint_"+pkg, func(t *testing.T) {
				h := newTestHarness(t)
				h.cfg.Arch = ArchAArch64
				h.pacmanOut = "linux-omarchy\n" + pkg + "\n"
				if rc := run([]string{"--check"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check failure for %s", pkg)
				}
				if got := h.stderr.String(); strings.Contains(got, "Replace ") {
					t.Fatalf("aarch64 must not suggest x86_64-only swap for %s, got:\n%s", pkg, got)
				}
			})
		}
	})

	t.Run("check_hardware_emits_and_respects_sole_kernel", func(t *testing.T) {
		t.Run("single_kernel_emits_hint", func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.Euid = func() int { return 1000 }
			h.backend = "limine"
			h.pacmanOut = "linux-omarchy\nv4l2loopback-dkms\n"
			if rc := run([]string{"--check-hardware"}, h.cfg); rc == 0 {
				t.Fatalf("expected --check-hardware failure")
			}
			want := "Replace v4l2loopback-dkms with: sudo pacman -S linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n"
			if got := h.stderr.String(); !strings.Contains(got, want) {
				t.Fatalf("stderr:\n%s\ndoes not contain:\n%s", got, want)
			}
		})

		t.Run("multi_kernel_omits_hint", func(t *testing.T) {
			h := newTestHarness(t)
			h.cfg.Euid = func() int { return 1000 }
			h.backend = "limine"
			writeFile(t, filepath.Join(h.cfg.ModulesDir, "6.12.1-lts", "pkgbase"), []byte("linux-lts\n"), 0o644)
			h.pacmanOut = "linux-omarchy\nlinux-lts\nv4l2loopback-dkms\n"
			if rc := run([]string{"--check-hardware"}, h.cfg); rc == 0 {
				t.Fatalf("expected --check-hardware failure")
			}
			if got := h.stderr.String(); strings.Contains(got, "Replace ") || strings.Contains(got, "sudo pacman") {
				t.Fatalf("multi-kernel --check-hardware must not print swap hint, got:\n%s", got)
			}
		})
	})

	t.Run("no_hint_when_unsafe_or_unknown", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(h *testHarness)
		}{
			{
				name: "unknown_dkms_pkg",
				mutate: func(h *testHarness) {
					h.pacmanOut = "linux-omarchy\nbroadcom-wl-dkms\n"
				},
			},
			{
				name: "dkms_status_without_pacman_pkg",
				mutate: func(h *testHarness) {
					h.dkmsOut = "v4l2loopback/0.15.4, 7.3.6-6-omarchy, x86_64: installed\n"
				},
			},
			{
				name: "dkms_dir_without_pacman_pkg",
				mutate: func(h *testHarness) {
					if err := os.MkdirAll(filepath.Join(h.cfg.DKMSDir, "v4l2loopback", "0.15.4"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "multi_kernel_machine",
				mutate: func(h *testHarness) {
					writeFile(t, filepath.Join(h.cfg.ModulesDir, "6.12.1-lts", "pkgbase"), []byte("linux-lts\n"), 0o644)
					h.pacmanOut = "linux-omarchy\nlinux-lts\nnvidia-580xx-dkms\n"
				},
			},
			{
				name: "non_linux_omarchy_kernel",
				mutate: func(h *testHarness) {
					writeFile(t, filepath.Join(h.cfg.ModulesDir, "7.3.6-6-omarchy", "pkgbase"), []byte("linux-omarchy-eevdf\n"), 0o644)
					h.pacmanOut = "linux-omarchy-eevdf\nnvidia-580xx-dkms\n"
				},
			},
			{
				name: "symlinked_second_kernel",
				mutate: func(h *testHarness) {
					extDir := filepath.Join(h.root, "ext-kernel")
					writeFile(t, filepath.Join(extDir, "pkgbase"), []byte("linux-lts\n"), 0o644)
					if err := os.Symlink(extDir, filepath.Join(h.cfg.ModulesDir, "6.12.1-lts")); err != nil {
						t.Fatal(err)
					}
					h.pacmanOut = "linux-omarchy\nlinux-lts\nnvidia-580xx-dkms\n"
				},
			},
			{
				name: "unknown_kernel_with_modules_builtin_no_pkgbase",
				mutate: func(h *testHarness) {
					writeFile(t, filepath.Join(h.cfg.ModulesDir, "6.12.1-custom", "modules.builtin"), []byte("kernel/foo.ko\n"), 0o644)
					h.pacmanOut = "linux-omarchy\nnvidia-580xx-dkms\n"
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newTestHarness(t)
				tc.mutate(h)
				if rc := run([]string{"--check"}, h.cfg); rc == 0 {
					t.Fatalf("expected --check failure for %s", tc.name)
				}
				if got := h.stderr.String(); strings.Contains(got, "Replace ") || strings.Contains(got, "sudo pacman") {
					t.Fatalf("%s must not print a swap hint, got:\n%s", tc.name, got)
				}
			})
		}
	})

	t.Run("deduplicates_with_dkms_status_and_dkms_dir", func(t *testing.T) {
		h := newTestHarness(t)
		h.dkmsOut = "v4l2loopback/0.15.4, 7.3.6-6-omarchy, x86_64: installed\n"
		if err := os.MkdirAll(filepath.Join(h.cfg.DKMSDir, "v4l2loopback", "0.15.4"), 0o755); err != nil {
			t.Fatal(err)
		}
		h.pacmanOut = "linux-omarchy\nv4l2loopback-dkms\n"
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure")
		}
		want := "Active DKMS modules (v4l2loopback-dkms,v4l2loopback/0.15.4) cannot load under lockdown=integrity. Replace v4l2loopback-dkms with: sudo pacman -S linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n"
		if got := h.stderr.String(); !strings.Contains(got, want) {
			t.Fatalf("stderr:\n%s\ndoes not contain:\n%s", got, want)
		}
	})

	t.Run("ignores_backup_dir_and_older_linux_omarchy_tree", func(t *testing.T) {
		h := newTestHarness(t)
		if err := os.MkdirAll(filepath.Join(h.cfg.ModulesDir, "backup"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(h.cfg.ModulesDir, "7.3.5-5-omarchy", "pkgbase"), []byte("linux-omarchy\n"), 0o644)
		h.pacmanOut = "linux-omarchy\nv4l2loopback-dkms\n"
		if rc := run([]string{"--check"}, h.cfg); rc == 0 {
			t.Fatalf("expected --check failure")
		}
		want := "Replace v4l2loopback-dkms with: sudo pacman -S linux-omarchy-v4l2loopback && sudo pacman -Rns v4l2loopback-dkms\n"
		if got := h.stderr.String(); !strings.Contains(got, want) {
			t.Fatalf("stderr:\n%s\ndoes not contain:\n%s", got, want)
		}
	})
}

func addIOMMUPCIDevice(t *testing.T, sysDir, bdf, vendor, device, class, driver string) {
	t.Helper()
	pciDir := filepath.Join(sysDir, "devices", "pci0000:00", bdf)
	writeFile(t, filepath.Join(pciDir, "vendor"), []byte(vendor+"\n"), 0o644)
	if device != "" {
		writeFile(t, filepath.Join(pciDir, "device"), []byte(device+"\n"), 0o644)
	}
	writeFile(t, filepath.Join(pciDir, "class"), []byte(class+"\n"), 0o644)
	if driver != "" {
		if err := os.Symlink("../../../../bus/pci/drivers/"+driver, filepath.Join(pciDir, "driver")); err != nil {
			t.Fatal(err)
		}
	}
	devsDir := filepath.Join(sysDir, "kernel", "iommu_groups", "1", "devices")
	if err := os.MkdirAll(devsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../devices/pci0000:00/"+bdf, filepath.Join(devsDir, bdf)); err != nil {
		t.Fatal(err)
	}
}

func TestStatusIOMMUIdentityGroups(t *testing.T) {
	passCases := []struct {
		name     string
		setup    func(*testHarness)
		wantLine string
	}{
		{
			name:     "all_dma_passes",
			setup:    func(*testHarness) {},
			wantLine: "PASS  IOMMU                  2/2 DMA groups\n",
		},
		{
			name: "amd_gpu_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:65:00.0", "0x1002", "0x15bf", "0x030000", "amdgpu")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "intel_igpu_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:00:02.0", "0x8086", "0xa7a0", "0x030000", "i915")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "amd_pcie_dummy_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:11:00.0", "0x1022", "0x145a", "0x130000", "")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "amd_npu_class_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:66:00.1", "0x1022", "0x1502", "0x118000", "")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "amd_npu_driver_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:66:00.1", "0x1022", "0x17f0", "0x120000", "amdxdna")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "direct_relaxable_reserved_region_passes",
			setup: func(h *testHarness) {
				grp := filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1")
				writeFile(t, filepath.Join(grp, "type"), []byte("identity\n"), 0o644)
				writeFile(t, filepath.Join(grp, "reserved_regions"), []byte("0x00000000fee00000 0x00000000feefffff msi\n0x000000003e000000 0x000000003fffffff direct-relaxable\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:00:14.0", "0x8086", "0x51ed", "0x0c0330", "xhci_hcd")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "non_pci_platform_device_passes",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				platDir := filepath.Join(h.cfg.SysDir, "devices", "platform", "ACPI0004:00")
				writeFile(t, filepath.Join(platDir, "uevent"), []byte("DRIVER=acpi\n"), 0o644)
				devsDir := filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "devices")
				if err := os.MkdirAll(devsDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../../../devices/platform/ACPI0004:00", filepath.Join(devsDir, "ACPI0004:00")); err != nil {
					t.Fatal(err)
				}
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
		{
			name: "direct_reserved_region_passes",
			setup: func(h *testHarness) {
				grp := filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1")
				writeFile(t, filepath.Join(grp, "type"), []byte("identity\n"), 0o644)
				writeFile(t, filepath.Join(grp, "reserved_regions"), []byte("0x000000003e000000 0x000000003fffffff direct\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:00:14.0", "0x8086", "0x51ed", "0x0c0330", "xhci_hcd")
			},
			wantLine: "PASS  IOMMU                  1/2 DMA groups (1 identity)\n",
		},
	}

	for _, tc := range passCases {
		t.Run(tc.name, func(t *testing.T) {
			h := makePassingStatus(t)
			tc.setup(h)
			if rc := run([]string{"status"}, h.cfg); rc != 0 {
				t.Fatalf("expected status pass, got %d:\n%s", rc, h.stdout.String())
			}
			if !strings.Contains(h.stdout.String(), tc.wantLine) {
				t.Fatalf("expected %q in output:\n%s", tc.wantLine, h.stdout.String())
			}
		})
	}

	failCases := []struct {
		name    string
		setup   func(*testHarness)
		wantSub string
		forbid  string
	}{
		{
			name: "unexpected_pci_nic_with_msi_region_fails",
			setup: func(h *testHarness) {
				grp := filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1")
				writeFile(t, filepath.Join(grp, "type"), []byte("identity\n"), 0o644)
				writeFile(t, filepath.Join(grp, "reserved_regions"), []byte("0x00000000fee00000 0x00000000feefffff msi\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:02:00.0", "0x8086", "0x15f3", "0x020000", "igc")
			},
			wantSub: "FAIL  IOMMU                  1/2 DMA groups (1 identity); bypassed: 0000:02:00.0 8086:15f3",
		},
		{
			name: "unexpected_pci_nvme_fails",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:03:00.0", "0x144d", "0xa80a", "0x010802", "nvme")
			},
			wantSub: "FAIL  IOMMU                  1/2 DMA groups (1 identity); bypassed: 0000:03:00.0 144d:a80a",
		},
		{
			name: "mixed_gpu_and_nic_group_fails_naming_nic",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:01:00.0", "0x1002", "0x73df", "0x030000", "amdgpu")
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:02:00.0", "0x8086", "0x15f3", "0x020000", "igc")
			},
			wantSub: "FAIL  IOMMU                  1/2 DMA groups (1 identity); bypassed: 0000:02:00.0 8086:15f3",
			forbid:  "0000:01:00.0",
		},
		{
			name: "non_amd_signal_controller_fails",
			setup: func(h *testHarness) {
				writeFile(t, filepath.Join(h.cfg.SysDir, "kernel", "iommu_groups", "1", "type"), []byte("identity\n"), 0o644)
				addIOMMUPCIDevice(t, h.cfg.SysDir, "0000:00:04.0", "0x8086", "0x461d", "0x118000", "proc_thermal")
			},
			wantSub: "FAIL  IOMMU                  1/2 DMA groups (1 identity); bypassed: 0000:00:04.0 8086:461d",
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			h := makePassingStatus(t)
			tc.setup(h)
			if rc := run([]string{"status"}, h.cfg); rc == 0 {
				t.Fatalf("expected status fail, got 0:\n%s", h.stdout.String())
			}
			out := h.stdout.String()
			if !strings.Contains(out, tc.wantSub) {
				t.Fatalf("expected %q in output:\n%s", tc.wantSub, out)
			}
			if tc.forbid != "" && strings.Contains(out, tc.forbid) {
				t.Fatalf("did not expect %q in output:\n%s", tc.forbid, out)
			}
		})
	}
}
