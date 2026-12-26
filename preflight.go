package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

func readTrimmed(path string) string {
	data, err := readSystemFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// checkEFISignature verifies path has exactly one signature and that it verifies
// against c.CAPEM. Listing errors fail closed instead of looking like zero extra signatures.
func checkEFISignature(c *Config, path string) (extraSig, verified bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, false, err
	}
	if info.Size() == 0 {
		return false, false, fmt.Errorf("%s is empty", path)
	}

	listOut, listErr, err := c.RunCmd("sbverify", "--list", path)
	if err != nil {
		return false, false, fmt.Errorf("sbverify --list %s failed: %s", path, formatCmdErr(listErr, err))
	}
	sigCount := 0
	for line := range strings.SplitSeq(string(listOut), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "signature ") {
			sigCount++
		}
	}
	if sigCount > 1 {
		return true, false, nil
	}
	if sigCount == 0 {
		return false, false, nil
	}

	if _, err := os.Stat(c.CAPEM); err != nil {
		return false, false, err
	}
	_, _, verifyErr := c.RunCmd("sbverify", "--cert", c.CAPEM, path)
	return false, verifyErr == nil, nil
}

// signedKernelInDir returns the signed EFI kernel path inside dir: on
// aarch64, linux-omarchy-efi-signed ships vmlinuz.efi.signed beside
// Limine's raw vmlinuz; on x86_64, vmlinuz itself is the signed PE binary.
func signedKernelInDir(c *Config, dir string) string {
	if c.Arch == ArchAArch64 {
		efiSigned := filepath.Join(dir, "vmlinuz.efi.signed")
		if info, err := os.Stat(efiSigned); err == nil && !info.IsDir() && info.Size() > 0 {
			return efiSigned
		}
	}
	vmlinuz := filepath.Join(dir, "vmlinuz")
	info, err := os.Stat(vmlinuz)
	if err != nil || info.IsDir() {
		return ""
	}
	return vmlinuz
}

func storedPreferredVmlinuz(c *Config) string {
	preferred := ""
	if out, _, err := c.RunCmd("omarchy-boot-sync", "preferred"); err == nil {
		preferred = strings.TrimSpace(string(out))
	}
	if preferred == "" {
		preferred = "linux-omarchy"
	}
	link := filepath.Join(c.StoreDir, "current", preferred)
	target, err := os.Readlink(link)
	if err != nil {
		return ""
	}
	return signedKernelInDir(c, filepath.Join(c.StoreDir, "images", filepath.Base(target)))
}

// tpmPCRBank returns the preferred active PCR bank exposed by tpm0
// ("sha256", "sha1", or ""), matching Linux drivers/char/tpm/tpm-sysfs.c.
func tpmPCRBank(c *Config) string {
	tpmDir := filepath.Join(c.SysDir, "class", "tpm", "tpm0")
	for _, bank := range []string{"sha256", "sha1"} {
		if info, err := os.Stat(filepath.Join(tpmDir, "pcr-"+bank)); err == nil && info.IsDir() {
			return bank
		}
	}
	return ""
}

const (
	iortHeaderSize  = 48
	iortNodeHdrSize = 16
	iortNodeSMMUV12 = 3
	iortNodeSMMUV3  = 4
)

// iortHasSMMU parses an ACPI IORT table (ARM DEN0049) and reports whether it is
// structurally valid and declares at least one SMMUv1/v2 or SMMUv3 node.
func iortHasSMMU(raw []byte) bool {
	if len(raw) < iortHeaderSize || string(raw[0:4]) != "IORT" {
		return false
	}
	tableLen := uint64(binary.LittleEndian.Uint32(raw[4:8]))
	if tableLen < iortHeaderSize || tableLen > uint64(len(raw)) {
		return false
	}
	numNodes := binary.LittleEndian.Uint32(raw[36:40])
	nodeOff := uint64(binary.LittleEndian.Uint32(raw[40:44]))
	if nodeOff < iortHeaderSize || nodeOff > tableLen {
		return false
	}

	foundSMMU := false
	off := nodeOff
	for range numNodes {
		if tableLen-off < iortNodeHdrSize {
			return false
		}
		nodeType := raw[off]
		nodeLen := uint64(binary.LittleEndian.Uint16(raw[off+1 : off+3]))
		if nodeLen < iortNodeHdrSize || nodeLen > tableLen-off {
			return false
		}
		if nodeType == iortNodeSMMUV12 || nodeType == iortNodeSMMUV3 {
			foundSMMU = true
		}
		off += nodeLen
	}
	return foundSMMU
}

// isACPITableName reports whether name matches an ACPI table signature exposed
// under /sys/firmware/acpi/tables: either the bare 4-char signature or a
// numbered instance (<sig>1 .. <sig>999) created by Linux drivers/acpi/sysfs.c
// when multiple tables share a signature.
func isACPITableName(name, sig string) bool {
	rest, ok := strings.CutPrefix(name, sig)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	if len(rest) > 3 || rest[0] == '0' {
		return false
	}
	for i := range len(rest) {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

func hasIOMMUHW(c *Config) (bool, error) {
	groupsDir := filepath.Join(c.SysDir, "kernel", "iommu_groups")
	if entries, err := os.ReadDir(groupsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				return true, nil
			}
		}
	}
	if c.Arch != ArchX86_64 && c.Arch != ArchAArch64 {
		return false, nil
	}
	tablesDir := filepath.Join(c.SysDir, "firmware", "acpi", "tables")
	entries, err := os.ReadDir(tablesDir)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return false, fmt.Errorf("cannot read %s to verify hardware IOMMU; run as root", tablesDir)
		}
		return false, nil
	}
	switch c.Arch {
	case ArchX86_64:
		for _, e := range entries {
			if !e.IsDir() && (isACPITableName(e.Name(), "DMAR") || isACPITableName(e.Name(), "IVRS")) {
				return true, nil
			}
		}
	case ArchAArch64:
		var permErr error
		for _, e := range entries {
			if e.IsDir() || !isACPITableName(e.Name(), "IORT") {
				continue
			}
			iortPath := filepath.Join(tablesDir, e.Name())
			raw, readErr := readSystemFile(iortPath)
			if readErr == nil {
				if iortHasSMMU(raw) {
					return true, nil
				}
				continue
			}
			if errors.Is(readErr, os.ErrPermission) && permErr == nil {
				permErr = fmt.Errorf("cannot read %s to verify ARM SMMU; run as root", iortPath)
			}
		}
		if permErr != nil {
			return false, permErr
		}
	}
	return false, nil
}

func dmiContains(c *Config, file, substr string) bool {
	val := readTrimmed(filepath.Join(c.SysDir, "class", "dmi", "id", file))
	return val != "" && strings.Contains(strings.ToLower(val), strings.ToLower(substr))
}

func isSteamDeck(c *Config) bool {
	if !dmiContains(c, "sys_vendor", "valve") {
		return false
	}
	return dmiContains(c, "product_name", "jupiter") || dmiContains(c, "product_name", "galileo")
}

func isZBookUltra(c *Config) bool {
	return dmiContains(c, "product_name", "ZBook Ultra G3a 16") ||
		dmiContains(c, "product_family", "ZBook Ultra G3a 16")
}

// zbookHasSleepQuirk reports whether the machine matches the exact DMI triple
// in linux-omarchy's amd_pmc s2idle quirk (HP + "HP ZBook Ultra G3a 16 inch" +
// board 8F6D, matched case-sensitively like Linux dmi_matches()).
func zbookHasSleepQuirk(c *Config) bool {
	dmi := func(file, substr string) bool {
		return strings.Contains(readTrimmed(filepath.Join(c.SysDir, "class", "dmi", "id", file)), substr)
	}
	return dmi("sys_vendor", "HP") &&
		dmi("product_name", "HP ZBook Ultra G3a 16 inch") &&
		dmi("board_name", "8F6D")
}

// zbookSleepFixed reports whether kver, a uname -r, is an x86_64 Omarchy kernel
// new enough to wake the ZBook Ultra G3a 16 without IOMMU passthrough. Older
// ones freeze for 80 seconds on every wake once Secure Boot turns passthrough off.
func zbookSleepFixed(kver string) bool {
	rest, ok := strings.CutSuffix(kver, "-omarchy")
	if !ok {
		rest, ok = strings.CutSuffix(kver, "-omarchy-eevdf")
	}
	if !ok {
		rest, ok = strings.CutSuffix(kver, "-omarchy-muqss")
	}
	if !ok {
		return false
	}
	verPart, relPart, ok := strings.Cut(rest, "-")
	if !ok {
		return false
	}
	parts := strings.Split(verPart, ".")
	if len(parts) != 3 {
		return false
	}
	raw := [4]string{parts[0], parts[1], parts[2], relPart}
	var v [4]int
	for i, s := range raw {
		if s == "" {
			return false
		}
		for j := range len(s) {
			if s[j] < '0' || s[j] > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return false
		}
		v[i] = n
	}
	return slices.Compare(v[:], []int{7, 3, 10, 6}) >= 0
}

func isAppleMac(c *Config) bool {
	if dmiContains(c, "sys_vendor", "apple") {
		return true
	}
	if _, err := c.LookPath("omarchy-pkg-present"); err == nil {
		if _, _, err := c.RunCmd("omarchy-pkg-present", "linux-t2"); err == nil {
			return true
		}
	}
	return false
}

type dkmsSwap struct {
	install   []string
	remove    bool
	onAArch64 bool
}

// dkmsPrebuiltSwaps maps *-dkms packages to the signed prebuilt packages built
// for linux-omarchy in omacom/omarchy-pkgs. Entries with remove=true do not
// declare conflicts=(<dkms-pkg>), so the DKMS package must be removed after
// installing the prebuilt module.
var dkmsPrebuiltSwaps = map[string]dkmsSwap{
	"nvidia-open-dkms":        {install: []string{"linux-omarchy-nvidia-open"}, onAArch64: true},
	"nvidia-580xx-dkms":       {install: []string{"linux-omarchy-nvidia-580xx"}},
	"intel-ipu7-drivers-dkms": {install: []string{"linux-omarchy-ipu7"}, remove: true},
	"v4l2loopback-dkms":       {install: []string{"linux-omarchy-v4l2loopback"}, remove: true, onAArch64: true},
	"openrazer-driver-dkms":   {install: []string{"linux-omarchy-openrazer", "openrazer-driver"}},
	"xpadneo-dkms":            {install: []string{"linux-omarchy-xpadneo", "xpadneo"}, onAArch64: true},
}

func soleLinuxOmarchyKernel(c *Config) bool {
	entries, err := os.ReadDir(c.ModulesDir)
	if err != nil {
		return false
	}
	found := false
	for _, e := range entries {
		modDir := filepath.Join(c.ModulesDir, e.Name())
		info, err := os.Stat(modDir)
		if err != nil || !info.IsDir() {
			continue
		}
		pkgbase := readTrimmed(filepath.Join(modDir, "pkgbase"))
		if pkgbase == "" {
			if _, err := os.Stat(filepath.Join(modDir, "modules.builtin")); err == nil {
				return false
			}
			continue
		}
		if pkgbase != "linux-omarchy" {
			return false
		}
		found = true
	}
	return found
}

func dkmsSwapHint(c *Config, dkmsPkgs []string) string {
	var from, install, remove []string
	for _, pkg := range dkmsPkgs {
		swap, ok := dkmsPrebuiltSwaps[pkg]
		if !ok {
			continue
		}
		if c.Arch != ArchX86_64 && (c.Arch != ArchAArch64 || !swap.onAArch64) {
			continue
		}
		from = append(from, pkg)
		install = append(install, swap.install...)
		if swap.remove {
			remove = append(remove, pkg)
		}
	}
	if len(from) == 0 || !soleLinuxOmarchyKernel(c) {
		return ""
	}
	cmd := "sudo pacman -S " + strings.Join(install, " ")
	if len(remove) > 0 {
		cmd += " && sudo pacman -Rns " + strings.Join(remove, " ")
	}
	return " Replace " + strings.Join(from, ", ") + " with: " + cmd
}

// signedLinuxOmarchyKernelPkgbase reports whether pkgbase is one of the
// Omarchy-signed kernels that enforces integrity lockdown for modules. The
// unsigned platform kernels (linux-omarchy-cix, linux-t2, linux-aurora) are
// intentionally excluded.
func signedLinuxOmarchyKernelPkgbase(pkgbase string) bool {
	switch pkgbase {
	case "linux-omarchy", "linux-omarchy-eevdf", "linux-omarchy-muqss", "linux-omarchy-aarch64":
		return true
	default:
		return false
	}
}

// linuxOmarchyReleases returns the installed /usr/lib/modules tree names whose
// pkgbase is one of the signed Omarchy kernels, mapped to that pkgbase, plus
// every recognized kernel tree. All signed trees are included, not just the
// running kernel, because a pending kernel update can load its DKMS modules on
// the next boot.
func linuxOmarchyReleases(c *Config) (omarchy map[string]string, all map[string]struct{}, ok bool) {
	entries, err := os.ReadDir(c.ModulesDir)
	if err != nil {
		return nil, nil, false
	}
	omarchy = make(map[string]string)
	all = make(map[string]struct{})
	for _, e := range entries {
		modDir := filepath.Join(c.ModulesDir, e.Name())
		info, err := os.Stat(modDir)
		if err != nil || !info.IsDir() {
			continue
		}
		pkgbase := readTrimmed(filepath.Join(modDir, "pkgbase"))
		if pkgbase == "" {
			if _, err := os.Stat(filepath.Join(modDir, "modules.builtin")); err != nil {
				continue
			}
		}
		all[e.Name()] = struct{}{}
		if signedLinuxOmarchyKernelPkgbase(pkgbase) {
			omarchy[e.Name()] = pkgbase
		}
	}
	return omarchy, all, true
}

func dkmsSignedReplacementInstalled(c *Config, pkg string, installed map[string]struct{}, omarchy map[string]string) bool {
	swap, ok := dkmsPrebuiltSwaps[pkg]
	if !ok || len(swap.install) == 0 || len(omarchy) == 0 {
		return false
	}
	if c.Arch != ArchX86_64 && (c.Arch != ArchAArch64 || !swap.onAArch64) {
		return false
	}
	driver := ""
	for _, prebuilt := range swap.install {
		if suffix, ok := strings.CutPrefix(prebuilt, "linux-omarchy-"); ok {
			driver = suffix
			break
		}
	}
	if driver == "" {
		return false
	}
	for _, pkgbase := range omarchy {
		if _, ok := installed[pkgbase+"-"+driver]; !ok {
			return false
		}
	}
	return true
}

func dkmsVersionKernelState(versionDir string, omarchy map[string]string, all map[string]struct{}) (active, recognized bool, err error) {
	entries, err := os.ReadDir(versionDir)
	if err != nil {
		return false, false, err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := all[e.Name()]; !ok {
			continue
		}
		recognized = true
		if _, ok := omarchy[e.Name()]; ok {
			return true, true, nil
		}
	}
	return false, recognized, nil
}

func detectDKMS(c *Config) ([]string, []string, error) {
	omarchyReleases, allReleases, kernelsKnown := linuxOmarchyReleases(c)
	filterKernels := kernelsKnown && len(omarchyReleases) > 0
	seen := make(map[string]struct{})

	if _, err := c.LookPath("dkms"); err == nil {
		out, errOut, err := c.RunCmd("dkms", "status")
		if err != nil {
			detail := strings.TrimSpace(string(errOut))
			if detail == "" {
				detail = strings.TrimSpace(string(out))
			}
			if detail == "" {
				detail = err.Error()
			}
			return nil, nil, fmt.Errorf("could not inspect DKMS status: %s", detail)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if !strings.Contains(line, "installed") && !strings.Contains(line, "built") {
				continue
			}
			parts := strings.SplitN(line, ",", 3)
			mod := strings.TrimSpace(parts[0])
			if mod == "" {
				continue
			}
			if filterKernels {
				var kernel string
				if len(parts) >= 2 {
					kernel = strings.TrimSpace(parts[1])
				}
				if len(parts) < 3 || kernel == "" {
					seen[mod] = struct{}{}
					continue
				}
				if _, ok := omarchyReleases[kernel]; !ok {
					continue
				}
			}
			seen[mod] = struct{}{}
		}
	}

	entries, err := os.ReadDir(c.DKMSDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("could not inspect %s: %w", c.DKMSDir, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		modDir := filepath.Join(c.DKMSDir, e.Name())
		subEntries, err := os.ReadDir(modDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, fmt.Errorf("could not inspect %s: %w", modDir, err)
		}
		for _, sub := range subEntries {
			if !sub.IsDir() || strings.HasPrefix(sub.Name(), "kernel-") || sub.Name() == "original_module" {
				continue
			}
			item := e.Name() + "/" + sub.Name()
			if filterKernels {
				versionDir := filepath.Join(modDir, sub.Name())
				active, recognized, err := dkmsVersionKernelState(versionDir, omarchyReleases, allReleases)
				if err != nil {
					return nil, nil, fmt.Errorf("could not inspect %s: %w", versionDir, err)
				}
				if recognized && !active {
					continue
				}
			}
			seen[item] = struct{}{}
		}
	}

	if filterKernels {
		for release := range omarchyReleases {
			updatesDir := filepath.Join(c.ModulesDir, release, "updates", "dkms")
			updates, err := os.ReadDir(updatesDir)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, nil, fmt.Errorf("could not inspect %s: %w", updatesDir, err)
			}
			for _, f := range updates {
				if f.IsDir() {
					continue
				}
				seen[filepath.Join(release, "updates", "dkms", f.Name())] = struct{}{}
			}
		}
	}

	var dkmsPkgs []string
	if _, err := c.LookPath("pacman"); err == nil {
		if out, _, err := c.RunCmd("pacman", "-Qq"); err == nil {
			installed := make(map[string]struct{})
			for line := range strings.SplitSeq(string(out), "\n") {
				pkg := strings.TrimSpace(line)
				if pkg != "" {
					installed[pkg] = struct{}{}
				}
			}
			for pkg := range installed {
				if !strings.HasSuffix(pkg, "-dkms") {
					continue
				}
				if dkmsSignedReplacementInstalled(c, pkg, installed, omarchyReleases) {
					continue
				}
				seen[pkg] = struct{}{}
				dkmsPkgs = append(dkmsPkgs, pkg)
			}
		}
	}

	if len(seen) == 0 {
		return nil, nil, nil
	}
	res := make([]string, 0, len(seen))
	for item := range seen {
		res = append(res, item)
	}
	sort.Strings(res)
	slices.Sort(dkmsPkgs)
	dkmsPkgs = slices.Compact(dkmsPkgs)
	return res, dkmsPkgs, nil
}

// hasEFISubpath walks parts case-insensitively under root so checks work on
// both VFAT and case-sensitive filesystems. When allowAnyLast is true, the
// final component matches either a file or a directory (matching shell -e).
func hasEFISubpath(root string, allowAnyLast bool, parts ...string) bool {
	if root == "" || len(parts) == 0 {
		return false
	}
	cur := root
	for i, want := range parts {
		entries, err := os.ReadDir(cur)
		if err != nil {
			return false
		}
		found := ""
		isLast := i == len(parts)-1
		for _, e := range entries {
			if strings.EqualFold(e.Name(), want) {
				if isLast {
					if allowAnyLast || !e.IsDir() {
						return true
					}
					continue
				}
				if e.IsDir() {
					found = filepath.Join(cur, e.Name())
					break
				}
			}
		}
		if found == "" {
			return false
		}
		cur = found
	}
	return false
}

// hasWindowsBootManager checks for EFI/Microsoft/Boot/bootmgfw.efi on the ESP.
func hasWindowsBootManager(c *Config) bool {
	return hasEFISubpath(c.espDir(), false, "EFI", "Microsoft", "Boot", "bootmgfw.efi")
}

// hasEFIMicrosoft matches omarchy-boot-sync fallback_ours (-e $ESP/EFI/Microsoft).
func hasEFIMicrosoft(esp string) bool {
	return hasEFISubpath(esp, true, "EFI", "Microsoft")
}

func hardwareProblems(c *Config) []string {
	var problems []string

	if _, ok := efiArchSuffix(c.Arch); !ok {
		problems = append(problems, fmt.Sprintf("Secure Boot setup is supported on x86_64 and aarch64 only (found %s).", c.Arch))
	}

	if info, err := os.Stat(filepath.Join(c.SysDir, "firmware", "efi")); err != nil || !info.IsDir() {
		problems = append(problems, "This machine booted in BIOS mode; UEFI firmware is required.")
	}

	if isAppleMac(c) {
		problems = append(problems, "Intel and T2 Macs are not supported for Omarchy Secure Boot.")
	}
	if isZBookUltra(c) {
		if !zbookHasSleepQuirk(c) {
			problems = append(problems, "HP ZBook Ultra G3a 16 requires IOMMU passthrough and is not supported for Omarchy Secure Boot.")
		} else if !zbookSleepFixed(c.KernelRelease()) {
			problems = append(problems, "HP ZBook Ultra G3a 16 needs linux-omarchy 7.3.10-6 or newer running to wake from sleep under Secure Boot. Update Omarchy and reboot first.")
		}
	}
	if isSteamDeck(c) {
		problems = append(problems, "Steam Deck has no standard firmware Secure Boot toggle and is not supported.")
	}

	tpmDev := filepath.Join(c.DevDir, "tpmrm0")
	tpmVer := readTrimmed(filepath.Join(c.SysDir, "class", "tpm", "tpm0", "tpm_version_major"))
	if _, err := os.Stat(tpmDev); err != nil || tpmVer != "2" {
		problems = append(problems, fmt.Sprintf("No TPM 2.0 device found (%s).", tpmDev))
	} else if tpmPCRBank(c) == "" {
		problems = append(problems, "TPM 2.0 device has no active SHA-256 or SHA-1 PCR bank (/sys/class/tpm/tpm0/pcr-sha256 and pcr-sha1 missing).")
	}

	if ok, err := hasIOMMUHW(c); err != nil {
		problems = append(problems, err.Error()+".")
	} else if !ok {
		problems = append(problems, "Hardware IOMMU (Intel VT-d, AMD-Vi, or ARM SMMU) is not enabled in firmware.")
	}

	if dkmsItems, dkmsPkgs, err := detectDKMS(c); err != nil {
		problems = append(problems, err.Error())
	} else if len(dkmsItems) > 0 {
		problems = append(problems, fmt.Sprintf("Active DKMS modules (%s) cannot load under lockdown=integrity.%s", strings.Join(dkmsItems, ","), dkmsSwapHint(c, dkmsPkgs)))
	}

	return problems
}

func reportPreflightProblems(c *Config, problems, missingPkgs []string) error {
	c.errln("Omarchy Secure Boot cannot be enabled on this machine:")
	for _, p := range problems {
		c.errf("  - %s\n", p)
	}
	if len(missingPkgs) > 0 {
		c.errf("Install or reinstall missing packages with: sudo pacman -S %s\n", strings.Join(missingPkgs, " "))
	}
	return &exitError{code: 1}
}

func checkHardware(c *Config) error {
	if problems := hardwareProblems(c); len(problems) > 0 {
		return reportPreflightProblems(c, problems, nil)
	}
	return nil
}

func checkPreflight(c *Config) ([]byte, error) {
	problems := hardwareProblems(c)

	backendOut, _, backendErr := c.RunCmd("omarchy-boot-backend")
	backend := strings.TrimSpace(string(backendOut))
	if backendErr != nil || backend != "systemd-boot" {
		problems = append(problems, "This machine does not boot systemd-boot. Setup > Security > Secure Boot in the Omarchy menu switches it first.")
	} else if phase := stateGet(c, "phase"); phase != "active" {
		problems = append(problems, fmt.Sprintf("The switch to systemd-boot is not finished yet (phase=%s).", phase))
	}

	if _, _, partErr := c.bootPartitions(); partErr != nil {
		problems = append(problems, partErr.Error())
	}

	journal := filepath.Join(c.StoreDir, "restore", "journal")
	if state := kvGet(journal, "STATE"); slices.Contains([]string{"pending", "swapping", "swapped"}, state) {
		problems = append(problems, "A snapshot restore is pending; finish or cancel it before enabling Secure Boot.")
	}

	hasSBVerify := true
	var missingPkgs []string
	for _, tool := range []string{"sbctl", "sbverify", "efibootmgr", "omarchy-boot-sync"} {
		if _, err := c.LookPath(tool); err != nil {
			switch tool {
			case "sbverify":
				hasSBVerify = false
				missingPkgs = append(missingPkgs, "sbsigntools")
				problems = append(problems, "sbsigntools is required (sbverify not found).")
			case "sbctl", "efibootmgr":
				missingPkgs = append(missingPkgs, tool)
				problems = append(problems, fmt.Sprintf("Required tool %q is not installed.", tool))
			default:
				problems = append(problems, fmt.Sprintf("Required tool %q is not installed.", tool))
			}
		}
	}

	caDER, _, caErr := verifyCA(c)
	if caErr != nil {
		problems = append(problems, caErr.Error()+".")
	}

	vmlinuz := storedPreferredVmlinuz(c)
	if vmlinuz == "" {
		problems = append(problems, fmt.Sprintf("No stored boot image found in %s/current; run omarchy-boot-rebuild first.", c.StoreDir))
	} else if caErr == nil && hasSBVerify {
		extra, ok, sigErr := checkEFISignature(c, vmlinuz)
		isAArch64Fallback := c.Arch == ArchAArch64 && filepath.Base(vmlinuz) == "vmlinuz"
		switch {
		case sigErr != nil:
			if isAArch64Fallback {
				missingPkgs = append(missingPkgs, "linux-omarchy-efi-signed")
			}
			problems = append(problems, fmt.Sprintf("Could not inspect stored kernel image signature (%s): %v.", vmlinuz, sigErr))
		case extra:
			pkgHint := "linux-omarchy"
			if filepath.Base(vmlinuz) == "vmlinuz.efi.signed" {
				pkgHint = "linux-omarchy-efi-signed"
			}
			if _, err := os.Stat(c.UsrSBCTLPost); err == nil && checkSBCTLPostGuardWritable(c) == nil && !isSBCTLPostGuarded(c) {
				problems = append(problems, fmt.Sprintf("Stored kernel image has an extra signature (likely re-signed by sbctl): %s. Run 'sudo omarchy-boot-secure guard-sbctl', untrack it from sbctl if tracked, reinstall %s, and run omarchy-boot-rebuild.", vmlinuz, pkgHint))
			} else {
				problems = append(problems, fmt.Sprintf("Stored kernel image has an extra signature (likely re-signed by sbctl): %s. Untrack it from sbctl, reinstall %s, and run omarchy-boot-rebuild.", vmlinuz, pkgHint))
			}
		case !ok:
			if isAArch64Fallback {
				missingPkgs = append(missingPkgs, "linux-omarchy-efi-signed")
			}
			problems = append(problems, fmt.Sprintf("Stored kernel image is not signed by the Omarchy Secure Boot Root CA (%s).", vmlinuz))
		}
	}

	if info, err := os.Stat(c.SignedLoader); err != nil || info.Size() == 0 {
		missingPkgs = append(missingPkgs, "systemd-boot-omarchy-signed")
		problems = append(problems, fmt.Sprintf("Signed systemd-boot loader is missing (%s).", c.SignedLoader))
	} else if caErr == nil && hasSBVerify {
		extra, ok, sigErr := checkEFISignature(c, c.SignedLoader)
		switch {
		case sigErr != nil:
			problems = append(problems, fmt.Sprintf("Could not inspect signed systemd-boot loader signature (%s): %v.", c.SignedLoader, sigErr))
		case extra:
			problems = append(problems, fmt.Sprintf("Signed systemd-boot loader has an extra signature (likely re-signed by sbctl): %s. Untrack it from sbctl and reinstall systemd-boot-omarchy-signed.", c.SignedLoader))
		case !ok:
			problems = append(problems, fmt.Sprintf("Signed systemd-boot loader is not signed by the Omarchy Secure Boot Root CA (%s).", c.SignedLoader))
		}
	}

	if err := checkSBCTLPostGuardWritable(c); err != nil {
		problems = append(problems, err.Error()+".")
	}

	if len(problems) > 0 {
		return nil, reportPreflightProblems(c, problems, missingPkgs)
	}
	return caDER, nil
}
