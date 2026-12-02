// Command omarchy-boot-secure manages opt-in UEFI Secure Boot setup, teardown,
// and posture verification for Omarchy on x86_64.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var version = "dev"

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// Config holds system paths and hooks so tests isolate every operation inside
// t.TempDir() without touching real system directories.
type Config struct {
	StoreDir         string
	ESPDir           string
	ModulesDir       string
	SysDir           string
	DevDir           string
	EFIVarsDir       string
	MachineIDFile    string
	ProcCmdline      string
	ProcKexec        string
	ProcTainted      string
	ProcBootID       string
	Arch             string
	CADER            string
	CAPEM            string
	ExpectedCASHA256 string
	SignedLoader     string
	SBCTLKeysDir     string
	SBCTLConf        string
	SBCTLFilesJSON   string
	SBCTLLegacyDir   string
	InitcpioPostDir  string
	UsrSBCTLPost     string
	DKMSDir          string

	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Euid           func() int
	KernelRelease  func() string
	Now            func() time.Time
	LookPath       func(file string) (string, error)
	RunCmd         func(name string, args ...string) (stdout, stderr []byte, err error)
	RunInteractive func(name string, args ...string) error
}

func (c *Config) outln(args ...any)          { _, _ = fmt.Fprintln(c.Stdout, args...) }
func (c *Config) outf(f string, args ...any) { _, _ = fmt.Fprintf(c.Stdout, f, args...) }
func (c *Config) errln(args ...any)          { _, _ = fmt.Fprintln(c.Stderr, args...) }
func (c *Config) errf(f string, args ...any) { _, _ = fmt.Fprintf(c.Stderr, f, args...) }

func (c *Config) espDir() string {
	if c.ESPDir != "" {
		return c.ESPDir
	}
	c.ESPDir = detectESP("/proc/mounts")
	return c.ESPDir
}

func defaultArch() string {
	if runtime.GOARCH == "amd64" {
		return "x86_64"
	}
	return runtime.GOARCH
}

func readSystemFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // reads controlled system paths from Config
}

func detectESP(procMounts string) string {
	data, err := readSystemFile(procMounts)
	if err != nil {
		return "/boot"
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "/efi" && fields[2] == "vfat" {
			return "/efi"
		}
	}
	return "/boot"
}

func defaultConfig() *Config {
	omarchyPath := os.Getenv("OMARCHY_PATH")
	if omarchyPath == "" {
		omarchyPath = "/usr/share/omarchy"
	}
	return &Config{
		StoreDir:         "/var/lib/omarchy/boot",
		ESPDir:           os.Getenv("OMARCHY_BOOT_ESP"),
		ModulesDir:       "/usr/lib/modules",
		SysDir:           "/sys",
		DevDir:           "/dev",
		EFIVarsDir:       "/sys/firmware/efi/efivars",
		MachineIDFile:    "/etc/machine-id",
		ProcCmdline:      "/proc/cmdline",
		ProcKexec:        "/proc/sys/kernel/kexec_load_disabled",
		ProcTainted:      "/proc/sys/kernel/tainted",
		ProcBootID:       "/proc/sys/kernel/random/boot_id",
		Arch:             defaultArch(),
		CADER:            filepath.Join(omarchyPath, "default", "boot", "omarchy-secure-boot-ca.der"),
		CAPEM:            filepath.Join(omarchyPath, "default", "boot", "omarchy-secure-boot-ca.pem"),
		ExpectedCASHA256: os.Getenv("OMARCHY_BOOT_CA_SHA256"),
		SignedLoader:     "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed",
		SBCTLConf:        "/etc/sbctl/sbctl.conf",
		SBCTLLegacyDir:   "/usr/share/secureboot",
		InitcpioPostDir:  "/etc/initcpio/post",
		UsrSBCTLPost:     defaultUsrSBCTLPost,
		DKMSDir:          "/var/lib/dkms",
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
		Euid:             os.Geteuid,
		KernelRelease:    defaultKernelRelease,
		Now:              func() time.Time { return time.Now().UTC() },
		LookPath:         exec.LookPath,
		RunCmd:           defaultRunCmd,
		RunInteractive:   defaultRunInteractive,
	}
}

func defaultRunCmd(name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.Command(name, args...) //nolint:gosec,noctx // invokes fixed system binaries (sbctl, sbverify, omarchy-boot-sync, etc.)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

func defaultRunInteractive(name string, args ...string) error {
	cmd := exec.Command(name, args...) //nolint:gosec,noctx // invokes fixed interactive prompt helper (gum)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func kvGet(path, key string) string {
	data, err := readSystemFile(path)
	if err != nil {
		return ""
	}
	prefix := key + "="
	val := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if after, ok := strings.CutPrefix(line, prefix); ok {
			val = after
		}
	}
	return val
}

func stateGet(c *Config, key string) string {
	return kvGet(filepath.Join(c.StoreDir, "state"), key)
}

func readNamespace(c *Config) (string, error) {
	data, err := readSystemFile(c.MachineIDFile)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if len(id) < 8 {
		return "", fmt.Errorf("machine-id %s is shorter than 8 characters", c.MachineIDFile)
	}
	return id[:8], nil
}

// filesEqual compares two non-empty files in 32 KiB chunks without loading
// entire kernels or loaders into memory.
func filesEqual(a, b string) bool {
	fa, err := os.Open(a) //nolint:gosec // compares controlled system paths
	if err != nil {
		return false
	}
	defer func() { _ = fa.Close() }()

	fb, err := os.Open(b) //nolint:gosec // compares controlled system paths
	if err != nil {
		return false
	}
	defer func() { _ = fb.Close() }()

	ia, err := fa.Stat()
	if err != nil || !ia.Mode().IsRegular() || ia.Size() == 0 {
		return false
	}
	ib, err := fb.Stat()
	if err != nil || !ib.Mode().IsRegular() || ia.Size() != ib.Size() {
		return false
	}

	bufA := make([]byte, 32*1024)
	bufB := make([]byte, 32*1024)
	for {
		na, errA := io.ReadFull(fa, bufA)
		nb, errB := io.ReadFull(fb, bufB)
		if na != nb || !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false
		}
		if errors.Is(errA, io.EOF) || errors.Is(errA, io.ErrUnexpectedEOF) {
			return errors.Is(errB, io.EOF) || errors.Is(errB, io.ErrUnexpectedEOF)
		}
		if errA != nil || errB != nil {
			return false
		}
	}
}

// atomicWriteFile writes to a dot-prefixed temp file (so globbing scanners like
// mkinitcpio post/* never discover it), syncs, and renames atomically.
func atomicWriteFile(path string, data []byte, mode os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmp)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func syncDir(dir string) error {
	df, err := os.Open(dir) //nolint:gosec // syncs managed directory path from Config
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func confirmPrompt(c *Config, prompt string) (bool, error) {
	if f, ok := c.Stdin.(*os.File); ok && isTTY(f) {
		if _, err := c.LookPath("gum"); err == nil && c.RunInteractive != nil {
			if err := c.RunInteractive("gum", "confirm", "--default=false", prompt); err != nil {
				if _, ok := errors.AsType[*exec.ExitError](err); ok {
					return false, nil
				}
				return false, err
			}
			return true, nil
		}
	}
	c.outf("%s [y/N] ", prompt)
	scanner := bufio.NewScanner(c.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return false, err
		}
		return false, nil
	}
	ans := strings.TrimSpace(scanner.Text())
	return strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes"), nil
}

func usageText() string {
	return "Usage: omarchy-boot-secure --check | enable [--yes] | disable [--yes] [--force] | status | --version\n"
}

func run(args []string, c *Config) int {
	if len(args) == 0 {
		c.errf("%s", usageText())
		return 2
	}

	var err error
	switch args[0] {
	case "--version", "-v":
		if len(args) != 1 {
			c.errf("%s", usageText())
			return 2
		}
		c.outf("omarchy-boot-secure %s\n", version)
		return 0
	case "--check":
		if len(args) != 1 {
			c.errf("%s", usageText())
			return 2
		}
		_, err = checkPreflight(c)
	case "enable":
		yes := false
		for _, arg := range args[1:] {
			if arg == "--yes" {
				yes = true
			} else {
				c.errf("omarchy-boot-secure: unknown option: %s\n", arg)
				return 2
			}
		}
		err = cmdEnable(c, yes)
	case "disable":
		yes := false
		force := false
		for _, arg := range args[1:] {
			switch arg {
			case "--yes":
				yes = true
			case "--force":
				force = true
			default:
				c.errf("omarchy-boot-secure: unknown option: %s\n", arg)
				return 2
			}
		}
		err = cmdDisable(c, yes, force)
	case "status":
		if len(args) != 1 {
			c.errf("%s", usageText())
			return 2
		}
		err = cmdStatus(c)
	default:
		c.errf("%s", usageText())
		return 2
	}

	if err == nil {
		return 0
	}
	if ee, ok := errors.AsType[*exitError](err); ok {
		if ee.msg != "" {
			c.errf("omarchy-boot-secure: %s\n", ee.msg)
		}
		return ee.code
	}
	c.errf("omarchy-boot-secure: %v\n", err)
	return 1
}

func main() {
	os.Exit(run(os.Args[1:], defaultConfig()))
}
