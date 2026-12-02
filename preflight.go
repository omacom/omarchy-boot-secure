package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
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
	vmlinuz := filepath.Join(c.StoreDir, "images", filepath.Base(target), "vmlinuz")
	info, err := os.Stat(vmlinuz)
	if err != nil || info.IsDir() {
		return ""
	}
	return vmlinuz
}

// hasTPMSHA256Bank reports whether tpm0 exposes an active SHA-256 PCR bank
// (Linux drivers/char/tpm/tpm-sysfs.c creates /sys/class/tpm/tpm0/pcr-sha256).
func hasTPMSHA256Bank(c *Config) bool {
	info, err := os.Stat(filepath.Join(c.SysDir, "class", "tpm", "tpm0", "pcr-sha256"))
	return err == nil && info.IsDir()
}

func hasIOMMUHW(c *Config) bool {
	groupsDir := filepath.Join(c.SysDir, "kernel", "iommu_groups")
	if entries, err := os.ReadDir(groupsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				return true
			}
		}
	}
	for _, table := range []string{"DMAR", "IVRS"} {
		if _, err := os.Stat(filepath.Join(c.SysDir, "firmware", "acpi", "tables", table)); err == nil {
			return true
		}
	}
	return false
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

func detectDKMS(c *Config) ([]string, error) {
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
			return nil, fmt.Errorf("could not inspect DKMS status: %s", detail)
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			if !strings.Contains(line, "installed") && !strings.Contains(line, "built") {
				continue
			}
			mod, _, _ := strings.Cut(line, ",")
			mod = strings.TrimSpace(mod)
			if mod != "" {
				seen[mod] = struct{}{}
			}
		}
	}

	if entries, err := os.ReadDir(c.DKMSDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			modDir := filepath.Join(c.DKMSDir, e.Name())
			subEntries, err := os.ReadDir(modDir)
			if err != nil {
				continue
			}
			for _, sub := range subEntries {
				if sub.IsDir() && !strings.HasPrefix(sub.Name(), "kernel-") && sub.Name() != "original_module" {
					seen[e.Name()+"/"+sub.Name()] = struct{}{}
				}
			}
		}
	}

	if _, err := c.LookPath("pacman"); err == nil {
		if out, _, err := c.RunCmd("pacman", "-Qq"); err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				pkg := strings.TrimSpace(line)
				if strings.HasSuffix(pkg, "-dkms") {
					seen[pkg] = struct{}{}
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil, nil
	}
	res := make([]string, 0, len(seen))
	for item := range seen {
		res = append(res, item)
	}
	sort.Strings(res)
	return res, nil
}

// hasWindowsBootManager checks for EFI/Microsoft/Boot/bootmgfw.efi on the ESP
// case-insensitively so it works on both VFAT and case-sensitive filesystems.
func hasWindowsBootManager(c *Config) bool {
	cur := c.espDir()
	parts := []string{"EFI", "Microsoft", "Boot", "bootmgfw.efi"}
	for i, want := range parts {
		entries, err := os.ReadDir(cur)
		if err != nil {
			return false
		}
		found := ""
		for _, e := range entries {
			if strings.EqualFold(e.Name(), want) {
				isLast := i == len(parts)-1
				if isLast && !e.IsDir() {
					return true
				}
				if !isLast && e.IsDir() {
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

func checkPreflight(c *Config) ([]byte, error) {
	var problems []string

	if c.Arch != "x86_64" && c.Arch != "amd64" {
		problems = append(problems, fmt.Sprintf("Secure Boot setup is supported on x86_64 only (found %s).", c.Arch))
	}

	if info, err := os.Stat(filepath.Join(c.SysDir, "firmware", "efi")); err != nil || !info.IsDir() {
		problems = append(problems, "This machine booted in BIOS mode; UEFI firmware is required.")
	}

	backendOut, _, backendErr := c.RunCmd("omarchy-boot-backend")
	backend := strings.TrimSpace(string(backendOut))
	if backendErr != nil || backend != "systemd-boot" {
		problems = append(problems, "This machine does not boot systemd-boot. Switch first via Update > Secure Bootloader (omarchy-update-secure-bootloader).")
	} else if phase := stateGet(c, "phase"); phase != "active" {
		problems = append(problems, fmt.Sprintf("The switch to systemd-boot is not finished yet (phase=%s).", phase))
	}

	journal := filepath.Join(c.StoreDir, "restore", "journal")
	if state := kvGet(journal, "STATE"); slices.Contains([]string{"pending", "swapping", "swapped"}, state) {
		problems = append(problems, "A snapshot restore is pending; finish or cancel it before enabling Secure Boot.")
	}

	if isAppleMac(c) {
		problems = append(problems, "Intel and T2 Macs are not supported for Omarchy Secure Boot.")
	}
	if isZBookUltra(c) {
		problems = append(problems, "HP ZBook Ultra G3a 16 requires IOMMU passthrough and is not supported for Omarchy Secure Boot.")
	}
	if isSteamDeck(c) {
		problems = append(problems, "Steam Deck has no standard firmware Secure Boot toggle and is not supported.")
	}

	tpmDev := filepath.Join(c.DevDir, "tpmrm0")
	tpmVer := readTrimmed(filepath.Join(c.SysDir, "class", "tpm", "tpm0", "tpm_version_major"))
	if _, err := os.Stat(tpmDev); err != nil || tpmVer != "2" {
		problems = append(problems, fmt.Sprintf("No TPM 2.0 device found (%s).", tpmDev))
	} else if !hasTPMSHA256Bank(c) {
		problems = append(problems, "TPM 2.0 device has no active SHA-256 PCR bank (/sys/class/tpm/tpm0/pcr-sha256 missing).")
	}

	if !hasIOMMUHW(c) {
		problems = append(problems, "Hardware IOMMU (Intel VT-d or AMD-Vi) is not enabled in firmware.")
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
		switch {
		case sigErr != nil:
			problems = append(problems, fmt.Sprintf("Could not inspect stored kernel image signature (%s): %v.", vmlinuz, sigErr))
		case extra:
			problems = append(problems, fmt.Sprintf("Stored kernel image has an extra signature (likely re-signed by sbctl): %s. Untrack it from sbctl, reinstall linux-omarchy, and run omarchy-boot-rebuild.", vmlinuz))
		case !ok:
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

	if dkmsItems, err := detectDKMS(c); err != nil {
		problems = append(problems, err.Error())
	} else if len(dkmsItems) > 0 {
		problems = append(problems, fmt.Sprintf("Active DKMS modules (%s) cannot load under lockdown=integrity.", strings.Join(dkmsItems, ",")))
	}

	if err := checkSBCTLPostGuardWritable(c); err != nil {
		problems = append(problems, err.Error()+".")
	}

	if len(problems) > 0 {
		c.errln("Omarchy Secure Boot cannot be enabled on this machine:")
		for _, p := range problems {
			c.errf("  - %s\n", p)
		}
		if len(missingPkgs) > 0 {
			c.errf("Install or reinstall missing packages with: sudo pacman -S %s\n", strings.Join(missingPkgs, " "))
		}
		return nil, &exitError{code: 1}
	}
	return caDER, nil
}
