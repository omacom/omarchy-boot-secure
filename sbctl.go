package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	defaultUsrSBCTLPost        = "/usr/lib/initcpio/post/sbctl"
	defaultSBCTLFilesJSON      = "/var/lib/sbctl/files.json"
	defaultSBCTLKeysDir        = "/var/lib/sbctl/keys"
	sbctlPostGuardMarker       = "# omarchy-boot-secure managed sbctl post hook"
	sbctlPostGuardLegacyMarker = "# managed by omarchy-boot-secure"
)

type sbctlFileEntry struct {
	File       string `json:"file"`
	OutputFile string `json:"output_file"`
}

func backupEFIVars(c *Config) error {
	backupRoot := filepath.Join(c.StoreDir, "efivars-backup")
	if err := os.MkdirAll(backupRoot, 0o700); err != nil {
		return fmt.Errorf("create efivars backup root: %w", err)
	}
	if err := os.Chmod(backupRoot, 0o700); err != nil { //nolint:gosec // directory requires 0700 (owner rwx)
		return fmt.Errorf("chmod efivars backup root: %w", err)
	}

	if _, err := os.Stat(c.EFIVarsDir); err != nil {
		return fmt.Errorf("read efivars directory %s: %w", c.EFIVarsDir, err)
	}

	vars := []string{
		filepath.Join(c.EFIVarsDir, "PK-"+efiGlobalGUID),
		filepath.Join(c.EFIVarsDir, "KEK-"+efiGlobalGUID),
		filepath.Join(c.EFIVarsDir, "db-"+efiSecDBGUID),
		filepath.Join(c.EFIVarsDir, "dbx-"+efiSecDBGUID),
	}

	stamp := c.Now().UTC().Format("20060102T150405Z")
	dir, err := os.MkdirTemp(backupRoot, stamp+".*")
	if err != nil {
		return fmt.Errorf("create efivars backup directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory requires 0700 (owner rwx)
		return fmt.Errorf("chmod efivars backup directory: %w", err)
	}

	copied := 0
	for _, src := range vars {
		data, err := readSystemFile(src)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("back up EFI variable %s: %w", src, err)
		}
		dst := filepath.Join(dir, filepath.Base(src))
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // writes inside freshly created 0700 backup directory
		if err != nil {
			return fmt.Errorf("create backup file %s: %w", dst, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("write backup file %s: %w", dst, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync backup file %s: %w", dst, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close backup file %s: %w", dst, err)
		}
		copied++
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync efivars backup directory %s: %w", dir, err)
	}
	if err := syncDir(backupRoot); err != nil {
		return fmt.Errorf("sync efivars backup root %s: %w", backupRoot, err)
	}
	c.outf("Backed up %d EFI Secure Boot variable(s) to %s\n", copied, dir)
	return nil
}

func isASUSOrGigabyte(c *Config) bool {
	for _, field := range []string{"board_vendor", "sys_vendor"} {
		if dmiContains(c, field, "asus") || dmiContains(c, field, "gigabyte") {
			return true
		}
	}
	return false
}

func hasDefaultEFIVars(c *Config) (bool, error) {
	for _, name := range []string{"dbDefault", "KEKDefault"} {
		raw, err := readSystemFile(filepath.Join(c.EFIVarsDir, name+"-"+efiGlobalGUID))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return false, fmt.Errorf("read %s: %w", name, err)
		}
		// UEFI 2.11 3.3: *Default variables are volatile (BS|RT, not NV bit 0x01).
		if len(raw) > 4 && raw[0]&0x01 == 0 {
			return true, nil
		}
	}
	return false, nil
}

// stageVendorCerts copies the maker's own db and KEK certificates into sbctl's
// custom folders. sbctl replaces both variables, and --firmware-builtin can only
// bring the maker's certificates back on firmware with dbDefault or KEKDefault.
func stageVendorCerts(c *Config, keysDir string, caDER []byte) error {
	if isASUSOrGigabyte(c) {
		return nil
	}
	if hasDefaults, err := hasDefaultEFIVars(c); err != nil || hasDefaults {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parse Root CA certificate: %w", err)
	}

	for _, v := range []struct{ name, guid string }{
		{"db", efiSecDBGUID},
		{"KEK", efiGlobalGUID},
	} {
		raw, err := readSystemFile(filepath.Join(c.EFIVarsDir, v.name+"-"+v.guid))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("read firmware %s: %w", v.name, err)
		}
		certs, err := parseESLCerts(raw)
		if err != nil {
			return fmt.Errorf("parse firmware %s: %w", v.name, err)
		}
		dir := filepath.Join(keysDir, "custom", v.name)
		for _, der := range certs {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				c.outf("Not keeping an unreadable certificate from firmware %s: %v\n", v.name, err)
				continue
			}
			// sbctl adds its own and Microsoft's certificates itself, and an
			// older Omarchy CA or sbctl key must not outlive its replacement.
			if slices.Contains(cert.Subject.Organization, "Microsoft Corporation") ||
				cert.Subject.CommonName == "Database Key" ||
				cert.Subject.CommonName == "Key Exchange Key" ||
				bytes.Equal(cert.RawSubject, ca.RawSubject) {
				continue
			}
			c.outf("Keeping the maker's certificate in firmware %s: %s\n", v.name, cert.Subject)
			// sbctl refuses to enroll when two custom files hold the same certificate.
			staged, err := dirHasFile(dir, der)
			if err != nil {
				return fmt.Errorf("inspect sbctl custom %s dir: %w", v.name, err)
			}
			if staged {
				continue
			}
			if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // matches sbctl custom db directory mode
				return fmt.Errorf("create sbctl custom %s dir: %w", v.name, err)
			}
			path := filepath.Join(dir, fmt.Sprintf("firmware-%x.der", sha256.Sum256(der)))
			if err := atomicWriteFile(path, der, 0o644); err != nil {
				return fmt.Errorf("stage firmware %s certificate for sbctl: %w", v.name, err)
			}
		}
	}
	return nil
}

func dirHasFile(dir string, data []byte) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		existing, err := readSystemFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return false, err
		}
		if bytes.Equal(existing, data) {
			return true, nil
		}
	}
	return false, nil
}

// pkWriteProtected reports whether sbctl stopped at a PK the firmware refuses
// to have written. Samsung's Galaxy Book4 Edge 16 drops its PK while Secure Boot
// is off, answers EFI_WRITE_PROTECTED (EROFS) to a new one, and puts its own back
// when Secure Boot is turned on, keeping the db and KEK it finds. sbctl writes
// db, KEK and PK in that order, so both are in by then.
func pkWriteProtected(c *Config, sbctlErr string) bool {
	if !strings.Contains(sbctlErr, "PK-"+efiGlobalGUID+": "+syscall.EROFS.Error()) {
		return false
	}
	present, err := pkPresent(c)
	return err == nil && !present
}

func enrollCA(c *Config, caDER []byte, mode keyWriteMode) (retErr error) {
	enrolled, err := caInDB(c, caDER)
	if err != nil {
		return fmt.Errorf("inspect firmware db: %w", err)
	}
	// Only skip enrollment when BOTH CA is in db AND the platform key is in
	// (protects against a partial prior run where db wrote before KEK/PK failed).
	if enrolled && (mode == keyWriteUser || pkEnrolled(c)) {
		// Keys that went in during this boot enforce at the next one. A run
		// that failed the old Setup Mode readback removed the marker, so put
		// it back before disable can pull the signed entries.
		if mode != keyWriteUser {
			if err := markPendingReboot(c); err != nil {
				return err
			}
		}
		c.outln("Omarchy Secure Boot Root CA is already enrolled in firmware db.")
		return nil
	}

	keysDir, _, err := resolveSBCTLPaths(c)
	if err != nil {
		return err
	}

	if mode == keyWriteUser {
		_, pkErr := os.Stat(filepath.Join(keysDir, "PK", "PK.key"))
		_, kekErr := os.Stat(filepath.Join(keysDir, "KEK", "KEK.key"))
		if pkErr != nil || kekErr != nil {
			return errors.New("firmware is not in Secure Boot Setup Mode. Enter UEFI firmware settings, clear Secure Boot keys (Setup Mode), and re-run omarchy-boot-secure enable")
		}
	}

	if err := backupEFIVars(c); err != nil {
		return err
	}

	customDBDir := filepath.Join(keysDir, "custom", "db")
	if err := os.MkdirAll(customDBDir, 0o755); err != nil { //nolint:gosec // matches sbctl custom db directory mode
		return fmt.Errorf("create sbctl custom db dir: %w", err)
	}
	customCAPath := filepath.Join(customDBDir, "omarchy-secure-boot-ca.der")
	if err := atomicWriteFile(customCAPath, caDER, 0o644); err != nil {
		return fmt.Errorf("stage Omarchy CA for sbctl: %w", err)
	}

	firmwareKeepsPK := false
	switch mode {
	case keyWriteSetup, keyWriteAudit:
		// sbctl always enrolls its local PK, KEK, and db certificate alongside
		// --custom db certificates. Per TCG PC Client PFP 1.06 §3.3.4.8, PCR 7
		// measures the full PK, KEK, db, and dbx contents (so enrollment changes
		// PCR 7 per machine and affects PCR 7-bound TPM unlocks); only the
		// per-image EV_EFI_VARIABLE_AUTHORITY events record the verifying
		// certificate (Omarchy Root CA). UEFI dbx updates remain managed by fwupd.
		if err := ensureSBCTLKeys(c, keysDir); err != nil {
			return err
		}
		if err := stageVendorCerts(c, keysDir, caDER); err != nil {
			return err
		}

		if mode == keyWriteSetup {
			args, err := sbctlEnrollArgs(c, keyWriteSetup)
			if err != nil {
				return err
			}

			if err := markPendingReboot(c); err != nil {
				return err
			}
			defer func() {
				if retErr != nil {
					if sm, smErr := efivarBool(c, "SetupMode"); smErr == nil && sm == 1 {
						_ = os.Remove(filepath.Join(c.StoreDir, ".secure-boot-pending-reboot"))
					}
				}
			}()
			if _, errOut, err := c.RunCmd("sbctl", args...); err != nil {
				msg := formatCmdErr(errOut, err)
				if firmwareKeepsPK = pkWriteProtected(c, msg); !firmwareKeepsPK {
					return fmt.Errorf("sbctl enroll-keys failed (%s). If an EFI variable is immutable, clear Secure Boot keys in UEFI firmware settings and retry", msg)
				}
			}
			break
		}

		// Audit Mode permits unauthenticated policy writes but does not expose
		// SetupMode, which sbctl requires. Export the signed updates and write
		// them ourselves, db -> verify -> KEK -> PK.
		if err := markPendingReboot(c); err != nil {
			return err
		}
		defer func() {
			if retErr != nil {
				removePendingRebootUnlessPKEnrolled(c)
			}
		}()
		if err := enrollCAInAuditMode(c, caDER); err != nil {
			return err
		}

	case keyWriteUser:
		c.outln("Existing sbctl keys found in User Mode; appending Omarchy Root CA to db without replacing PK/KEK.")
		if _, errOut, err := c.RunCmd("sbctl", "enroll-keys", "--custom", "--append", "--partial", "db", "--ignore-immutable"); err != nil {
			return fmt.Errorf("sbctl enroll-keys --append failed (%s). Existing keys were not modified", formatCmdErr(errOut, err))
		}
	}

	enrolled, err = caInDB(c, caDER)
	if err != nil {
		return fmt.Errorf("read back firmware db after enrollment: %w", err)
	}
	if !enrolled {
		return errors.New("enrollment completed, but the Omarchy Root CA was not found in firmware db on readback")
	}
	postSetupMode, err := efivarBool(c, "SetupMode")
	if err != nil {
		if mode == keyWriteAudit && pkEnrolled(c) {
			c.outln("Keys are enrolled. This firmware does not expose Setup Mode until Secure Boot is enabled.")
			return nil
		}
		return fmt.Errorf("read back UEFI SetupMode after enrollment: %w", err)
	}
	if firmwareKeepsPK {
		// Nothing enforces until Secure Boot is turned on by hand, so disable
		// stays available.
		_ = os.Remove(filepath.Join(c.StoreDir, ".secure-boot-pending-reboot"))
		c.outln("Keys are enrolled. This firmware keeps its own platform key and leaves Secure Boot off until you turn it on.")
		c.outln("Restart into the UEFI firmware settings and set Secure Boot to on. If Omarchy does not start with it on, turn it off again.")
		return nil
	}
	if postSetupMode != 0 {
		if !pkEnrolled(c) {
			return errors.New("firmware is still in Setup Mode after sbctl enroll-keys; PK enrollment did not complete")
		}
		c.outln("Keys are enrolled. This firmware leaves Setup Mode at the next boot.")
	}
	return nil
}

// ensureSBCTLKeys creates the local sbctl hierarchy when any key is missing.
func ensureSBCTLKeys(c *Config, keysDir string) error {
	need := false
	for _, key := range []string{"PK", "KEK", "db"} {
		if _, err := os.Stat(filepath.Join(keysDir, key, key+".key")); err != nil {
			need = true
			break
		}
	}
	if !need {
		c.outf("Keeping existing sbctl keys in %s.\n", keysDir)
		return nil
	}
	if _, errOut, err := c.RunCmd("sbctl", "create-keys"); err != nil {
		return fmt.Errorf("sbctl create-keys failed: %s", formatCmdErr(errOut, err))
	}
	return nil
}

// enrollCAInAuditMode enrolls exported authenticated updates when the firmware
// permits policy writes but omits SetupMode, which sbctl requires. db is
// verified before KEK and PK are written, so a bad export cannot take the
// platform out of Audit Mode with an untrusted db.
func enrollCAInAuditMode(c *Config, caDER []byte) error {
	dir, err := os.MkdirTemp("", "omarchy-secure-boot-keys-*")
	if err != nil {
		return fmt.Errorf("create key export directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	args, err := sbctlEnrollArgs(c, keyWriteAudit)
	if err != nil {
		return err
	}
	// sbctl 0.18 signs the exported db update with the db key instead of KEK
	// (fixed after 0.18 by commit 37cc4fb4). Audit Mode accepts unauthenticated
	// policy writes, so the update is still accepted; that is why this path
	// exists instead of sbctl enroll-keys directly.
	if _, errOut, err := c.RunCmdInDir(dir, "sbctl", args...); err != nil {
		return fmt.Errorf("sbctl enroll-keys --export failed (%s)", formatCmdErr(errOut, err))
	}

	data, err := readSystemFile(filepath.Join(dir, "db.auth"))
	if err != nil {
		return fmt.Errorf("read exported db update: %w", err)
	}
	if err := writeEFIAuth(c, "db", efiSecDBGUID, data); err != nil {
		return fmt.Errorf("write db to firmware: %w. If an EFI variable is immutable, clear Secure Boot keys in UEFI firmware settings and retry", err)
	}
	enrolled, err := caInDB(c, caDER)
	if err != nil {
		return fmt.Errorf("inspect firmware db after Audit Mode write: %w", err)
	}
	if !enrolled {
		return errors.New("exported db update does not contain the Omarchy Root CA; stopped before enrolling KEK and PK")
	}

	for _, v := range []struct{ name, guid string }{
		{"KEK", efiGlobalGUID},
		{"PK", efiGlobalGUID},
	} {
		data, readErr := readSystemFile(filepath.Join(dir, v.name+".auth"))
		if readErr != nil {
			return fmt.Errorf("read exported %s update: %w", v.name, readErr)
		}
		if writeErr := writeEFIAuth(c, v.name, v.guid, data); writeErr != nil {
			return fmt.Errorf("write %s to firmware: %w. If an EFI variable is immutable, clear Secure Boot keys in UEFI firmware settings and retry", v.name, writeErr)
		}
	}
	return nil
}

// sbctlEnrollArgs builds the enroll-keys arguments shared by Setup and Audit
// Mode. --ignore-immutable is only meaningful for the real enrollment; sbctl
// skips its immutable check when exporting.
func sbctlEnrollArgs(c *Config, mode keyWriteMode) ([]string, error) {
	args := []string{"enroll-keys"}
	if mode == keyWriteAudit {
		args = append(args, "--export", "auth")
	}
	args = append(args, "--microsoft", "--custom")
	if mode != keyWriteAudit {
		args = append(args, "--ignore-immutable")
	}
	// Skip --firmware-builtin on ASUS/Gigabyte: some boards write duplicate
	// builtin-db entries into Vendor Keys and reject boot with a Secure Boot
	// Violation before systemd-boot loads.
	if !isASUSOrGigabyte(c) {
		hasDefaults, err := hasDefaultEFIVars(c)
		if err != nil {
			return nil, err
		}
		if hasDefaults {
			args = append(args, "--firmware-builtin")
		}
	}
	return args, nil
}

// removePendingRebootUnlessPKEnrolled clears the pending-reboot marker after a
// failed enrollment unless a PK is present. A PK means the platform may have
// left Setup/Audit Mode, so disable must keep refusing; an unreadable PK is
// treated the same way (fail closed).
func removePendingRebootUnlessPKEnrolled(c *Config) {
	if present, err := pkPresent(c); err != nil || present {
		return
	}
	_ = os.Remove(filepath.Join(c.StoreDir, ".secure-boot-pending-reboot"))
}

const (
	efiVarAuthAttributes = 0x1 | 0x2 | 0x4 | 0x20 // NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | TIME_BASED_AUTH
	fsIOCGetFlags        = 0x80086601             // _IOR('f', 1, long) on 64-bit Linux (amd64/arm64)
	fsIOCSetFlags        = 0x40086602             // _IOW('f', 2, long) on 64-bit Linux (amd64/arm64)
	fsImmutableFL        = 0x10                   // FS_IMMUTABLE_FL
)

// clearEFIVarImmutable clears FS_IMMUTABLE_FL on an existing efivarfs variable
// so a retry after a partial enrollment or PK-only key clear can overwrite db
// or KEK without hitting EPERM. Non-efivarfs filesystems (such as tmpfs/ext4 in
// unit tests) return ENOTTY/EOPNOTSUPP/EINVAL and are ignored.
func efivarIoctl(fd, req uintptr, val *int32) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(val))) //nolint:gosec // standard Linux FS_IOC_GETFLAGS/FS_IOC_SETFLAGS ioctl
	return errno
}

func clearEFIVarImmutable(path string) (func(), error) {
	return clearEFIVarImmutableWith(path, efivarIoctl)
}

func clearEFIVarImmutableWith(path string, ioctlFn func(fd, req uintptr, val *int32) syscall.Errno) (func(), error) {
	f, err := os.Open(path) //nolint:gosec // path is an efivarfs entry under Config.EFIVarsDir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return func() {}, nil
		}
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only descriptor used only for ioctl

	var flags int32
	if errno := ioctlFn(f.Fd(), fsIOCGetFlags, &flags); errno != 0 {
		if errors.Is(errno, syscall.ENOTTY) || errors.Is(errno, syscall.EOPNOTSUPP) || errors.Is(errno, syscall.EINVAL) {
			return func() {}, nil
		}
		return nil, errno
	}
	if flags&fsImmutableFL == 0 {
		return func() {}, nil
	}

	cleared := flags &^ fsImmutableFL
	if errno := ioctlFn(f.Fd(), fsIOCSetFlags, &cleared); errno != 0 {
		return nil, errno
	}

	restore := func() {
		rf, rErr := os.Open(path) //nolint:gosec // path is an efivarfs entry under Config.EFIVarsDir
		if rErr != nil {
			return
		}
		defer rf.Close() //nolint:errcheck // best-effort restore of efivarfs immutable flag
		restored := flags
		_ = ioctlFn(rf.Fd(), fsIOCSetFlags, &restored)
	}
	return restore, nil
}

// writeEFIAuth writes a signed EFI update (EFI_VARIABLE_AUTHENTICATION_2) to
// efivarfs in one write, prefixed by the variable attributes. Clears and
// restores FS_IMMUTABLE_FL if the variable already exists (for example after a
// partial prior enrollment or on firmware where only PK was cleared).
func writeEFIAuth(c *Config, name, guid string, data []byte) (retErr error) {
	if len(data) == 0 {
		return errors.New("empty authenticated update")
	}
	path := filepath.Join(c.EFIVarsDir, name+"-"+guid)
	restoreImmutable, err := clearEFIVarImmutable(path)
	if err != nil {
		return err
	}
	defer restoreImmutable()

	buf := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(buf, efiVarAuthAttributes)
	copy(buf[4:], data)
	// No O_TRUNC: efivarfs replaces the whole variable on write.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644) //nolint:gosec // efivarfs requires these bits
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()
	n, err := f.Write(buf)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return fmt.Errorf("short write to %s: %d of %d bytes", path, n, len(buf))
	}
	return nil
}

// pkEnrolled reports whether firmware holds a platform key certificate. Some
// firmware (HP, ASUS/AMI) keeps reporting SetupMode=1 until the next boot after
// the PK is written, so the PK variable is the proof that enrollment completed.
// Anything unreadable or unparsable counts as not enrolled.
func pkEnrolled(c *Config) bool {
	raw, err := readSystemFile(filepath.Join(c.EFIVarsDir, "PK-"+efiGlobalGUID))
	if err != nil {
		return false
	}
	certs, err := parseESLCerts(raw)
	return err == nil && len(certs) > 0
}

type sbctlRuntimeConfig struct {
	Keydir  string `json:"keydir"`
	FilesDB string `json:"files_db"`
}

func resolveSBCTLPaths(c *Config) (keysDir, filesJSON string, err error) {
	keysDir = c.SBCTLKeysDir
	filesJSON = c.SBCTLFilesJSON
	if keysDir != "" && filesJSON != "" {
		return keysDir, filesJSON, nil
	}
	if c.SBCTLConf != "" {
		if _, statErr := os.Stat(c.SBCTLConf); statErr == nil {
			out, errOut, runErr := c.RunCmd("sbctl", "--disable-landlock", "--json", "--config", c.SBCTLConf, "setup", "--print-config")
			if runErr != nil {
				return "", "", fmt.Errorf("read sbctl config %s: %s", c.SBCTLConf, formatCmdErr(errOut, runErr))
			}
			var sc sbctlRuntimeConfig
			if err := json.Unmarshal(out, &sc); err != nil {
				return "", "", fmt.Errorf("parse sbctl config JSON: %w", err)
			}
			if keysDir == "" && sc.Keydir != "" {
				keysDir = sc.Keydir
			}
			if filesJSON == "" && sc.FilesDB != "" {
				filesJSON = sc.FilesDB
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", "", fmt.Errorf("inspect sbctl config %s: %w", c.SBCTLConf, statErr)
		} else if c.SBCTLLegacyDir != "" {
			if info, legacyErr := os.Stat(c.SBCTLLegacyDir); legacyErr == nil && info.IsDir() {
				if keysDir == "" {
					keysDir = filepath.Join(c.SBCTLLegacyDir, "keys")
				}
				if filesJSON == "" {
					filesJSON = filepath.Join(c.SBCTLLegacyDir, "files.db")
				}
			} else if legacyErr != nil && !errors.Is(legacyErr, os.ErrNotExist) {
				return "", "", fmt.Errorf("inspect legacy sbctl directory %s: %w", c.SBCTLLegacyDir, legacyErr)
			}
		}
	}
	if keysDir == "" {
		keysDir = defaultSBCTLKeysDir
	}
	if filesJSON == "" {
		filesJSON = defaultSBCTLFilesJSON
	}
	return keysDir, filesJSON, nil
}

func fallbackLoaderIsOurs(path string) (bool, error) {
	data, err := readSystemFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, fmt.Errorf("inspect fallback loader %s: %w", path, err)
	}
	return bytes.Contains(data, []byte("systemd-boot")) ||
		bytes.Contains(data, []byte("Limine")) ||
		bytes.Contains(data, []byte("limine")), nil
}

func sbctlTrackedOmarchyPaths(c *Config) ([]string, error) {
	_, filesJSON, err := resolveSBCTLPaths(c)
	if err != nil {
		return nil, err
	}
	data, err := readSystemFile(filesJSON)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", filesJSON, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}

	var files map[string]sbctlFileEntry
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filesJSON, err)
	}

	ns, nsErr := readNamespace(c)
	esp, boot, err := c.bootPartitions()
	if err != nil {
		return nil, err
	}
	espClean := filepath.Clean(esp)
	bootClean := filepath.Clean(boot)
	storeClean := filepath.Clean(c.StoreDir)
	modClean := filepath.Clean(c.ModulesDir)
	signedLoader := filepath.Clean(c.SignedLoader)
	suffix, ok := efiArchSuffix(c.Arch)
	if !ok {
		return nil, fmt.Errorf("unsupported architecture %q", c.Arch)
	}
	espLoaderLower := strings.ToLower(filepath.Join(espClean, "EFI", "systemd", "systemd-boot"+suffix+".efi"))
	fallbackLoader := filepath.Join(espClean, "EFI", "BOOT", "BOOT"+strings.ToUpper(suffix)+".EFI")
	fallbackLoaderLower := strings.ToLower(fallbackLoader)
	fallbackChecked := false
	fallbackOurs := false
	nsPrefixLower := ""
	if nsErr == nil && ns != "" {
		nsPrefixLower = strings.ToLower(filepath.Join(bootClean, "omarchy-"+ns) + string(filepath.Separator))
	}
	imagesDir := filepath.Join(storeClean, "images")

	matchesOmarchy := func(rawPath string) (bool, error) {
		if rawPath == "" {
			return false, nil
		}
		p := filepath.Clean(rawPath)
		pLower := strings.ToLower(p)
		if nsPrefixLower != "" && strings.HasPrefix(pLower, nsPrefixLower) {
			return true, nil
		}
		if pLower == espLoaderLower || p == signedLoader {
			return true, nil
		}
		if pLower == fallbackLoaderLower {
			if !fallbackChecked {
				// Match omarchy-boot-sync fallback_ours: never claim EFI/BOOT
				// on a split XBOOTLDR layout or beside EFI/Microsoft.
				if bootClean != espClean || hasEFIMicrosoft(espClean) {
					fallbackOurs = false
				} else {
					ours, fbErr := fallbackLoaderIsOurs(fallbackLoader)
					if fbErr != nil {
						return false, fbErr
					}
					fallbackOurs = ours
				}
				fallbackChecked = true
			}
			return fallbackOurs, nil
		}
		base := filepath.Base(p)
		isKernel := base == "vmlinuz" || (c.Arch == ArchAArch64 && base == "vmlinuz.efi.signed")
		if isKernel {
			parent := filepath.Dir(p)
			if filepath.Dir(parent) == imagesDir {
				return true, nil
			}
			if filepath.Dir(parent) == modClean {
				pkgbase := readTrimmed(filepath.Join(parent, "pkgbase"))
				if strings.HasPrefix(pkgbase, "linux-omarchy") {
					return true, nil
				}
			}
		}
		return false, nil
	}

	var matched []string
	for key, entry := range files {
		if key == "" {
			continue
		}
		out := entry.OutputFile
		if out == "" {
			out = entry.File
		}
		if out == "" {
			out = key
		}
		ok, matchErr := matchesOmarchy(out)
		if matchErr != nil {
			return nil, matchErr
		}
		if ok {
			matched = append(matched, key)
		}
	}
	sort.Strings(matched)
	return matched, nil
}

func untrackSBCTLPaths(c *Config) error {
	paths, err := sbctlTrackedOmarchyPaths(c)
	if err != nil {
		return err
	}
	for _, key := range paths {
		if _, errOut, err := c.RunCmd("sbctl", "remove-file", key); err != nil {
			return fmt.Errorf("sbctl remove-file %s failed: %s", key, formatCmdErr(errOut, err))
		}
		c.outf("Untracked %s from sbctl so Omarchy signatures stay intact.\n", key)
	}
	if len(paths) > 0 {
		remaining, err := sbctlTrackedOmarchyPaths(c)
		if err != nil {
			return err
		}
		if len(remaining) > 0 {
			return fmt.Errorf("sbctl still tracks Omarchy Secure Boot binaries after removal: %s", strings.Join(remaining, ", "))
		}
		c.outln("Restoring clean Omarchy signatures on the ESP.")
	}
	return nil
}

func isManagedGuardContent(data []byte) bool {
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == sbctlPostGuardMarker || line == sbctlPostGuardLegacyMarker {
			return true
		}
	}
	return false
}

func shellQuote(s string) (string, error) {
	if strings.ContainsAny(s, "\x00\n\r") {
		return "", fmt.Errorf("path %q contains control characters", s)
	}
	return "\x27" + strings.ReplaceAll(s, "\x27", "\x27\\\x27\x27") + "\x27", nil
}

func checkSBCTLPostGuardWritable(c *Config) error {
	if _, err := os.Stat(c.UsrSBCTLPost); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect %s: %w", c.UsrSBCTLPost, err)
	}

	guard := filepath.Join(c.InitcpioPostDir, "sbctl")
	info, err := os.Lstat(guard)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect %s: %w", guard, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular %s (not managed by omarchy-boot-secure)", guard)
	}
	data, err := readSystemFile(guard)
	if err != nil {
		return fmt.Errorf("read %s: %w", guard, err)
	}
	if !isManagedGuardContent(data) {
		return fmt.Errorf("refusing to overwrite custom %s (missing %q marker)", guard, sbctlPostGuardMarker)
	}
	return nil
}

func installSBCTLPostGuard(c *Config) (bool, error) {
	if _, err := os.Stat(c.UsrSBCTLPost); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect %s: %w", c.UsrSBCTLPost, err)
	}
	if err := checkSBCTLPostGuardWritable(c); err != nil {
		return false, err
	}
	if err := os.MkdirAll(c.InitcpioPostDir, 0o755); err != nil { //nolint:gosec // /etc/initcpio/post requires 0755
		return false, fmt.Errorf("create %s: %w", c.InitcpioPostDir, err)
	}

	qCAPEM, err := shellQuote(c.CAPEM)
	if err != nil {
		return false, err
	}
	qUsrPost, err := shellQuote(c.UsrSBCTLPost)
	if err != nil {
		return false, err
	}

	script := []byte(fmt.Sprintf(`#!/usr/bin/bash
%s
KERNEL_FILE="$1"
UKI_FILE="$3"
IMAGE_FILE="$KERNEL_FILE"
if [[ -n ${KERNELDESTINATION:-} && -f ${KERNELDESTINATION:-} ]]; then
  IMAGE_FILE="$KERNELDESTINATION"
fi
if [[ -n $UKI_FILE ]]; then
  IMAGE_FILE="$UKI_FILE"
fi
if [[ -n $IMAGE_FILE && -s $IMAGE_FILE && -r %s ]] && sbverify --cert %s "$IMAGE_FILE" >/dev/null 2>&1; then
  exit 0
fi
if [[ -x %s ]]; then
  exec %s "$@"
fi
`, sbctlPostGuardMarker, qCAPEM, qCAPEM, qUsrPost, qUsrPost))

	guard := filepath.Join(c.InitcpioPostDir, "sbctl")
	if info, err := os.Lstat(guard); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o755 {
		if existing, readErr := readSystemFile(guard); readErr == nil && bytes.Equal(existing, script) {
			return false, nil
		}
	}
	if err := atomicWriteFile(guard, script, 0o755); err != nil {
		return false, fmt.Errorf("write %s: %w", guard, err)
	}
	if err := syncDir(c.InitcpioPostDir); err != nil {
		return false, err
	}
	return true, nil
}

// isSBCTLPostGuarded reports whether the managed /etc/initcpio/post/sbctl hook
// is present and executable.
func isSBCTLPostGuarded(c *Config) bool {
	guard := filepath.Join(c.InitcpioPostDir, "sbctl")
	info, err := os.Lstat(guard)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	data, err := readSystemFile(guard)
	return err == nil && isManagedGuardContent(data)
}

func formatCmdErr(errOut []byte, err error) string {
	s := strings.TrimSpace(string(errOut))
	if s != "" {
		return s
	}
	return err.Error()
}
