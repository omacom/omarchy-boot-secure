package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func requireRoot(c *Config, subcmd string) error {
	if c.Euid() != 0 {
		return fmt.Errorf("%s must be run as root (try: sudo omarchy-boot-secure %s)", subcmd, subcmd)
	}
	return nil
}

func cmdEnable(c *Config, yes bool) error {
	if err := requireRoot(c, "enable"); err != nil {
		return err
	}
	if !yes && stateGet(c, "secure_boot") == "enabled" {
		if sb, sbErr := efivarBool(c, "SecureBoot"); sbErr == nil && sb == 1 {
			if sm, smErr := efivarBool(c, "SetupMode"); smErr == nil && sm == 0 {
				if caDER, _, caErr := verifyCA(c); caErr == nil {
					if enrolled, err := caInDB(c, caDER); err == nil && enrolled {
						c.outln("Omarchy Secure Boot is already enabled. Run 'sudo omarchy-boot-secure status' to check posture.")
						return nil
					}
				}
			}
		}
	}
	caDER, err := checkPreflight(c)
	if err != nil {
		return err
	}

	if _, errOut, err := c.RunCmd("omarchy-boot-sync", "secure-check"); err != nil {
		return fmt.Errorf("boot store or ESP is not ready for Secure Boot: %s", formatCmdErr(errOut, err))
	}

	if !yes {
		winDetected := hasWindowsBootManager(c)
		c.outln()
		if winDetected {
			c.outf("WARNING: Windows Boot Manager detected on %s.\n", c.espDir())
			c.outln("If BitLocker is enabled, save your recovery key and suspend BitLocker in Windows before enrolling keys:")
			c.outln("  manage-bde -protectors -disable C: -RebootCount 0")
			c.outln("After enrollment, boot Windows directly, then re-enable BitLocker:")
			c.outln("  manage-bde -protectors -enable C:")
			c.outln()
		}
		c.outln("Before enabling Omarchy Secure Boot:")
		c.outln("  - Hibernation stops working under lockdown=integrity.")
		if !winDetected {
			c.outln("  - If you dual-boot Windows with BitLocker, save your recovery key and suspend it in Windows first:")
			c.outln("      manage-bde -protectors -disable C: -RebootCount 0")
			c.outln("    After booting Windows directly, re-enable it:")
			c.outln("      manage-bde -protectors -enable C:")
		}
		c.outln("  - Existing snapshots taken before Secure Boot are unsigned and cannot boot while Secure Boot is on.")
		c.outln()

		ok, err := confirmPrompt(c, "Enroll Omarchy Secure Boot Root CA and switch boot entries?")
		if err != nil {
			return err
		}
		if !ok {
			c.outln("Aborted.")
			return nil
		}
	}

	if err := os.MkdirAll(c.StoreDir, 0o755); err != nil { //nolint:gosec // StoreDir is /var/lib/omarchy/boot
		return fmt.Errorf("prepare boot store: %w", err)
	}
	unlock, err := acquireLock(filepath.Join(c.StoreDir, ".secure-boot.lock"))
	if err != nil {
		return fmt.Errorf("lock Secure Boot transition: %w", err)
	}
	defer unlock()

	// Recheck custom hook refusal under the lock before any mutation.
	if err := checkSBCTLPostGuardWritable(c); err != nil {
		return err
	}

	mode, err := firmwareKeyWriteMode(c)
	if err != nil {
		// Audit firmware can keep hiding SetupMode after a successful
		// enrollment. If the CA and PK are already in place, a repeat enable
		// only needs the idempotent signed entries and guard; take the User
		// Mode path so enrollCA skips the keys and the Audit writer never
		// replaces an existing PK.
		if enrolled, caErr := caInDB(c, caDER); caErr == nil && enrolled && pkEnrolled(c) {
			mode = keyWriteUser
		} else {
			return fmt.Errorf("read firmware key state: %w", err)
		}
	}

	if mode != keyWriteUser {
		// In Setup or Audit Mode firmware is not enforcing yet. Publish the
		// signed loader and Type 1 entries FIRST so a power loss right after PK
		// enrollment never leaves an unsigned default entry selected.
		if err := untrackSBCTLPaths(c); err != nil {
			return err
		}
		if _, err := installSBCTLPostGuard(c); err != nil {
			return err
		}
		if _, errOut, err := c.RunCmd("omarchy-boot-sync", "secure-enable"); err != nil {
			return fmt.Errorf("failed to publish Secure Boot entries (firmware keys were not modified): %s", formatCmdErr(errOut, err))
		}
		if err := enrollCA(c, caDER, mode); err != nil {
			return err
		}
	} else {
		// In User Mode firmware may already be enforcing owner keys. Back up
		// and enroll/append CA FIRST so a refused or failed enrollment never
		// overwrites the active owner-signed ESP loader.
		if err := enrollCA(c, caDER, mode); err != nil {
			return err
		}
		if err := untrackSBCTLPaths(c); err != nil {
			return err
		}
		if _, err := installSBCTLPostGuard(c); err != nil {
			return err
		}
		if _, errOut, err := c.RunCmd("omarchy-boot-sync", "secure-enable"); err != nil {
			return fmt.Errorf("failed to activate Secure Boot entries: %s", formatCmdErr(errOut, err))
		}
	}

	c.outln("Omarchy Secure Boot is configured. Reboot and verify with: sudo omarchy-boot-secure status")
	c.outln("Note: do not sign Omarchy's kernel or systemd-boot with sbctl; they are already signed by Omarchy.")
	return nil
}

func cmdDisable(c *Config, yes, force bool) error {
	if err := requireRoot(c, "disable"); err != nil {
		return err
	}

	checkFirmwareOff := func() error {
		if force {
			return nil
		}
		sb, err := efivarBool(c, "SecureBoot")
		if err != nil {
			return fmt.Errorf("could not read UEFI SecureBoot state (%s). Confirm Secure Boot is off in firmware or pass --force", c.EFIVarsDir)
		}
		if sb != 0 {
			return errors.New("secure boot is still enabled in UEFI firmware. Turn Secure Boot off in firmware settings, boot Omarchy, and then run omarchy-boot-secure disable (or pass --force if your UKIs are signed)")
		}
		if err := checkPendingReboot(c); err != nil {
			return err
		}
		return nil
	}

	if err := checkFirmwareOff(); err != nil {
		return err
	}

	if !yes {
		ok, err := confirmPrompt(c, "Disable Omarchy Secure Boot entries and remove Secure Boot kernel switches?")
		if err != nil {
			return err
		}
		if !ok {
			c.outln("Aborted.")
			return nil
		}
	}

	if err := os.MkdirAll(c.StoreDir, 0o755); err != nil { //nolint:gosec // StoreDir is /var/lib/omarchy/boot
		return fmt.Errorf("prepare boot store: %w", err)
	}
	unlock, err := acquireLock(filepath.Join(c.StoreDir, ".secure-boot.lock"))
	if err != nil {
		return fmt.Errorf("lock Secure Boot transition: %w", err)
	}
	defer unlock()

	if err := checkFirmwareOff(); err != nil {
		return err
	}
	if _, errOut, err := c.RunCmd("omarchy-boot-sync", "secure-disable"); err != nil {
		return fmt.Errorf("failed to restore standard boot entries: %s", formatCmdErr(errOut, err))
	}
	// Keep the managed /etc/initcpio/post/sbctl guard in place: disable leaves
	// local sbctl keys on disk, and the stock hook re-signs Omarchy kernels in
	// place on the next mkinitcpio run even when files.json is empty. The guard
	// skips only Omarchy-signed images and delegates everything else to sbctl.
	_ = os.Remove(filepath.Join(c.StoreDir, ".secure-boot-pending-reboot"))
	c.outln("Omarchy Secure Boot entries removed.")
	return nil
}

func cmdGuardSBCTL(c *Config) error {
	if err := requireRoot(c, "guard-sbctl"); err != nil {
		return err
	}
	if _, err := os.Stat(c.UsrSBCTLPost); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			c.outln("sbctl mkinitcpio hook is not installed.")
			return nil
		}
		return fmt.Errorf("inspect %s: %w", c.UsrSBCTLPost, err)
	}
	if err := os.MkdirAll(c.StoreDir, 0o755); err != nil { //nolint:gosec // StoreDir is /var/lib/omarchy/boot
		return fmt.Errorf("prepare boot store: %w", err)
	}
	unlock, err := acquireLock(filepath.Join(c.StoreDir, ".secure-boot.lock"))
	if err != nil {
		return fmt.Errorf("lock Secure Boot transition: %w", err)
	}
	defer unlock()

	changed, err := installSBCTLPostGuard(c)
	if err != nil {
		return err
	}
	if !changed {
		c.outln("sbctl mkinitcpio hook is already guarded.")
		return nil
	}
	c.outf("Installed %s to keep sbctl from re-signing Omarchy kernels.\n", filepath.Join(c.InitcpioPostDir, "sbctl"))
	return nil
}

func nonEmptyFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func markPendingReboot(c *Config) error {
	bootID := readTrimmed(c.ProcBootID)
	if bootID == "" {
		return fmt.Errorf("read current boot ID from %s", c.ProcBootID)
	}
	marker := filepath.Join(c.StoreDir, ".secure-boot-pending-reboot")
	if err := atomicWriteFile(marker, []byte(bootID+"\n"), 0o600); err != nil {
		return fmt.Errorf("record pending Secure Boot reboot: %w", err)
	}
	return syncDir(c.StoreDir)
}

func checkPendingReboot(c *Config) error {
	marker := filepath.Join(c.StoreDir, ".secure-boot-pending-reboot")
	data, err := readSystemFile(marker)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read pending Secure Boot reboot marker %s: %w", marker, err)
	}
	stored := strings.TrimSpace(string(data))
	current := readTrimmed(c.ProcBootID)
	if current == "" || stored == "" || stored == current {
		return errors.New("secure boot keys were enrolled during this boot and will enforce on the next reboot. Reboot and turn Secure Boot off in firmware settings before running disable (or pass --force)")
	}
	return nil
}

// validType1Conf matches systemd-boot entry parsing: last linux directive wins,
// values are full trimmed strings, and required Secure Boot options are present.
func validType1Conf(esp, confPath, ns, liveID string) bool {
	data, err := readSystemFile(confPath)
	if err != nil {
		return false
	}
	wantLinux := "/omarchy-" + ns + "/" + liveID + "/vmlinuz"
	wantInitrd := "/omarchy-" + ns + "/" + liveID + "/initramfs.img"
	var lastLinux string
	var initrds []string
	var optLines []string
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		idx := strings.IndexAny(trimmed, " \t")
		if idx < 0 {
			continue
		}
		key := trimmed[:idx]
		val := strings.TrimSpace(trimmed[idx+1:])
		switch key {
		case "linux":
			lastLinux = val
		case "efi", "uki", "uki-url":
			// systemd-boot rejects entries mixing linux with efi/uki/uki-url (LOADER_BAD).
			return false
		case "devicetree", "devicetree-overlay":
			// Under Secure Boot, aarch64 DTBs are bundled in the signed kernel image, not loaded from external ESP files.
			return false
		case "initrd":
			initrds = append(initrds, val)
		case "options":
			optLines = append(optLines, val)
		}
	}
	if lastLinux != wantLinux || len(initrds) == 0 {
		return false
	}
	hasWantInitrd := false
	for _, rd := range initrds {
		if !strings.HasPrefix(rd, "/") {
			return false
		}
		rel := filepath.FromSlash(strings.TrimPrefix(rd, "/"))
		if !filepath.IsLocal(rel) {
			return false
		}
		if !nonEmptyFile(filepath.Join(esp, rel)) {
			return false
		}
		if rd == wantInitrd {
			hasWantInitrd = true
		}
	}
	if !hasWantInitrd {
		return false
	}
	kopts := splitKernelCmdline(strings.Join(optLines, " "))
	hasLockdown := slices.Contains(kopts, "lockdown=integrity") || slices.Contains(kopts, "lockdown=confidentiality")
	hasIOMMU := iommuPassthroughOff(kopts)
	hasKexec := kexecCmdlineDisabled(kopts)
	return hasLockdown && hasIOMMU && hasKexec
}

// kexecCmdlineDisabled matches Linux fs/proc/proc_sysctl.c sysctl. or sysctl/ cmdline syntax.
func kexecCmdlineDisabled(tokens []string) bool {
	return slices.Contains(tokens, "sysctl.kernel.kexec_load_disabled=1") ||
		slices.Contains(tokens, "sysctl/kernel/kexec_load_disabled=1")
}

// splitKernelCmdline tokenizes a Linux kernel command line like lib/cmdline.c
// next_arg(), respecting double quotes and stopping at an unquoted "--".
func splitKernelCmdline(s string) []string {
	var tokens []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		inQuote := false
		for i < len(s) {
			c := s[i]
			if c == '"' {
				inQuote = !inQuote
			} else if !inQuote && (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
				break
			}
			i++
		}
		tok := s[start:i]
		if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
			tok = tok[1 : len(tok)-1]
		} else if k, v, ok := strings.Cut(tok, "="); ok && len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			tok = k + "=" + v[1:len(v)-1]
		}
		if tok == "--" {
			break
		}
		tokens = append(tokens, tok)
	}
	return tokens
}

// parseKernelBool matches Linux lib/kstrtox.c kstrtobool().
func parseKernelBool(s string) (val, ok bool) {
	if len(s) == 0 {
		return false, false
	}
	switch s[0] {
	case 'e', 'E', 'y', 'Y', 't', 'T', '1':
		return true, true
	case 'd', 'D', 'n', 'N', 'f', 'F', '0':
		return false, true
	case 'o', 'O':
		if len(s) >= 2 {
			switch s[1] {
			case 'n', 'N':
				return true, true
			case 'f', 'F':
				return false, true
			}
		}
	}
	return false, false
}

// iommuPassthroughOff reports whether kernel cmdline tokens leave IOMMU passthrough off.
func iommuPassthroughOff(tokens []string) bool {
	off := false
	for _, tok := range tokens {
		switch {
		case strings.HasPrefix(tok, "iommu.passthrough="):
			if pt, ok := parseKernelBool(strings.TrimPrefix(tok, "iommu.passthrough=")); ok {
				off = !pt
			}
		case strings.HasPrefix(tok, "iommu="):
			for part := range strings.SplitSeq(strings.TrimPrefix(tok, "iommu="), ",") {
				switch part {
				case "pt":
					off = false
				case "nopt":
					off = true
				}
			}
		}
	}
	return off
}

// identityGroupBypassedDevices returns PCI devices in an identity IOMMU group
// that lack a firmware direct reserved region and are not known kernel-default
// identity exceptions (display controllers, AMD PCIe dummy functions, AMD NPUs).
func identityGroupBypassedDevices(groupDir string) []string {
	for line := range strings.SplitSeq(readTrimmed(filepath.Join(groupDir, "reserved_regions")), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && (fields[2] == "direct" || fields[2] == "direct-relaxable") {
			return nil
		}
	}
	entries, err := os.ReadDir(filepath.Join(groupDir, "devices"))
	if err != nil {
		return nil
	}
	var bypassed []string
	for _, e := range entries {
		devDir := filepath.Join(groupDir, "devices", e.Name())
		vendor := strings.ToLower(readTrimmed(filepath.Join(devDir, "vendor")))
		class := strings.ToLower(readTrimmed(filepath.Join(devDir, "class")))
		if vendor == "" || class == "" || allowedIdentityPCIDevice(devDir, vendor, class) {
			continue
		}
		id := e.Name() + " " + strings.TrimPrefix(vendor, "0x")
		if dev := strings.ToLower(readTrimmed(filepath.Join(devDir, "device"))); dev != "" {
			id += ":" + strings.TrimPrefix(dev, "0x")
		}
		bypassed = append(bypassed, id)
	}
	return bypassed
}

func allowedIdentityPCIDevice(devDir, vendor, class string) bool {
	if strings.HasPrefix(class, "0x03") {
		return true
	}
	if vendor != "0x1022" {
		return false
	}
	if strings.HasPrefix(class, "0x1300") || strings.HasPrefix(class, "0x1180") {
		return true
	}
	target, err := os.Readlink(filepath.Join(devDir, "driver"))
	return err == nil && filepath.Base(target) == "amdxdna"
}

func cmdStatus(c *Config) error {
	failed := false
	check := func(ok bool, label, detail string) {
		if ok {
			c.outf("PASS  %-22s %s\n", label, detail)
		} else {
			c.outf("FAIL  %-22s %s\n", label, detail)
			failed = true
		}
	}

	// 1. omarchy config
	stateVal := stateGet(c, "secure_boot")
	if stateVal != "enabled" {
		stateVal = "off"
	}
	check(stateVal == "enabled", "omarchy config", "secure_boot="+stateVal)

	// 2. firmware secure boot
	sb, sbErr := efivarBool(c, "SecureBoot")
	sm, smErr := efivarBool(c, "SetupMode")
	sbText := "missing"
	if sbErr == nil {
		sbText = strconv.FormatUint(uint64(sb), 10)
	}
	smText := "missing"
	if smErr == nil {
		smText = strconv.FormatUint(uint64(sm), 10)
	}
	check(sbErr == nil && smErr == nil && sb == 1 && sm == 0,
		"firmware secure boot",
		fmt.Sprintf("SecureBoot=%s SetupMode=%s", sbText, smText))

	// 3. omarchy CA in db
	caDER, caHex, caErr := verifyCA(c)
	if caErr != nil {
		check(false, "omarchy CA in db", caErr.Error())
	} else {
		enrolled, err := caInDB(c, caDER)
		if err != nil {
			check(false, "omarchy CA in db", err.Error())
		} else {
			check(enrolled, "omarchy CA in db", fmt.Sprintf("SHA-256 %s...", caHex[:16]))
		}
	}

	// 4. TPM 2.0
	tpmVer := readTrimmed(filepath.Join(c.SysDir, "class", "tpm", "tpm0", "tpm_version_major"))
	if tpmVer == "" {
		tpmVer = "none"
	}
	_, tpmDevErr := os.Stat(filepath.Join(c.DevDir, "tpmrm0"))
	tpmBank := tpmPCRBank(c)
	tpmDetail := "version=" + tpmVer
	if tpmDevErr == nil && tpmVer == "2" {
		switch tpmBank {
		case "sha1":
			tpmDetail += "; SHA-1 PCR bank active"
		case "":
			tpmDetail += "; no active SHA-256 or SHA-1 PCR bank"
		}
	}
	check(tpmDevErr == nil && tpmVer == "2" && tpmBank != "", "TPM 2.0", tpmDetail)

	// 5. PCR 7 authority
	if caErr != nil {
		check(false, "PCR 7 authority", caErr.Error())
	} else {
		pcr7OK, pcr7Detail := checkPCR7Authority(c, caDER)
		check(pcr7OK, "PCR 7 authority", pcr7Detail)
	}

	// 6. IOMMU
	cmdlineTokens := splitKernelCmdline(readTrimmed(c.ProcCmdline))
	iommuCnt, dmaCnt, identityCnt, otherCnt := 0, 0, 0, 0
	var bypassedDevs []string
	groupsDir := filepath.Join(c.SysDir, "kernel", "iommu_groups")
	if entries, err := os.ReadDir(groupsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			iommuCnt++
			groupDir := filepath.Join(groupsDir, e.Name())
			switch readTrimmed(filepath.Join(groupDir, "type")) {
			case "DMA", "DMA-FQ":
				dmaCnt++
			case "identity":
				identityCnt++
				bypassedDevs = append(bypassedDevs, identityGroupBypassedDevices(groupDir)...)
			default:
				otherCnt++
			}
		}
	}
	ptOff := iommuPassthroughOff(cmdlineTokens)
	iommuDetail := fmt.Sprintf("%d/%d DMA groups", dmaCnt, iommuCnt)
	if identityCnt > 0 {
		iommuDetail = fmt.Sprintf("%d/%d DMA groups (%d identity)", dmaCnt, iommuCnt, identityCnt)
	}
	if len(bypassedDevs) > 0 {
		slices.Sort(bypassedDevs)
		iommuDetail += "; bypassed: " + strings.Join(bypassedDevs, ", ")
	}
	if !ptOff {
		iommuDetail += "; iommu.passthrough=0 missing or overridden"
	}
	check(iommuCnt > 0 && dmaCnt > 0 && otherCnt == 0 && len(bypassedDevs) == 0 && ptOff, "IOMMU", iommuDetail)

	// 7. lockdown
	lockdownVal := readTrimmed(filepath.Join(c.SysDir, "kernel", "security", "lockdown"))
	lockdownOK := false
	lockdownMode := "off"
	switch {
	case strings.Contains(lockdownVal, "[confidentiality]"):
		lockdownMode = "confidentiality"
		lockdownOK = slices.Contains(cmdlineTokens, "lockdown=confidentiality") || slices.Contains(cmdlineTokens, "lockdown=integrity")
	case strings.Contains(lockdownVal, "[integrity]"):
		lockdownMode = "integrity"
		lockdownOK = slices.Contains(cmdlineTokens, "lockdown=integrity")
	}
	check(lockdownOK, "lockdown", lockdownMode)

	// 8. kexec disabled
	kexecVal := readTrimmed(c.ProcKexec)
	if kexecVal == "" {
		kexecVal = "0"
	}
	kexecCmdline := kexecCmdlineDisabled(cmdlineTokens)
	kexecDetail := "sysctl=" + kexecVal
	if !kexecCmdline {
		kexecDetail += "; sysctl.kernel.kexec_load_disabled=1 missing on cmdline"
	}
	check(kexecVal == "1" && kexecCmdline, "kexec disabled", kexecDetail)

	// 9. BPF LSM + BTF
	lsmVal := readTrimmed(filepath.Join(c.SysDir, "kernel", "security", "lsm"))
	if lsmVal == "" {
		lsmVal = "none"
	}
	hasBPF := slices.Contains(strings.Split(lsmVal, ","), "bpf")
	check(hasBPF && nonEmptyFile(filepath.Join(c.SysDir, "kernel", "btf", "vmlinux")), "BPF LSM + BTF", lsmVal)

	// 10. running kernel (on-disk image matching uname -r)
	kver := c.KernelRelease()
	runningOK := false
	if kver != "" && caErr == nil {
		if runningVmlinuz := signedKernelInDir(c, filepath.Join(c.ModulesDir, kver)); runningVmlinuz != "" {
			extra, ok, sigErr := checkEFISignature(c, runningVmlinuz)
			runningOK = sigErr == nil && !extra && ok
		}
	}
	check(runningOK, "running kernel", kver)

	// 11. unsigned modules (bit 13 = 8192 is TAINT_UNSIGNED_MODULE; bit 12 = 4096 TAINT_OOT_MODULE is allowed)
	taintStr := readTrimmed(c.ProcTainted)
	taint, taintErr := strconv.ParseUint(taintStr, 10, 64)
	if taintErr != nil {
		taint = 8192
	}
	check(taintErr == nil && (taint&8192) == 0, "unsigned modules", fmt.Sprintf("tainted=%d", taint))

	// 12. ESP loader
	esp, boot, partErr := c.bootPartitions()
	if partErr != nil {
		check(false, "ESP loader", partErr.Error())
	} else if suffix, ok := efiArchSuffix(c.Arch); !ok {
		check(false, "ESP loader", fmt.Sprintf("unsupported architecture %q", c.Arch))
	} else {
		espLoader := filepath.Join(esp, "EFI", "systemd", "systemd-boot"+suffix+".efi")
		if _, err := os.Stat(espLoader); errors.Is(err, os.ErrPermission) {
			check(false, "ESP loader", espLoader+" (permission denied; run with sudo)")
		} else {
			loaderOK := false
			if caErr == nil && filesEqual(c.SignedLoader, espLoader) {
				extra, ok, sigErr := checkEFISignature(c, espLoader)
				loaderOK = sigErr == nil && !extra && ok
			}
			check(loaderOK, "ESP loader", espLoader)
		}
	}

	// 13. ESP/XBOOTLDR kernel + Type 1 entry & initramfs
	ns, nsErr := readNamespace(c)
	storedVmlinuz := storedPreferredVmlinuz(c)
	switch {
	case partErr != nil:
		check(false, "ESP kernel", partErr.Error())
	case nsErr != nil || storedVmlinuz == "":
		check(false, "ESP kernel", "no stored preferred boot image")
	default:
		liveID := filepath.Base(filepath.Dir(storedVmlinuz))
		bootImgDir := filepath.Join(boot, "omarchy-"+ns, liveID)
		bootKernel := filepath.Join(bootImgDir, "vmlinuz")
		bootInitrd := filepath.Join(bootImgDir, "initramfs.img")
		bootConf := filepath.Join(boot, "loader", "entries", "omarchy-"+ns+"-"+liveID+".conf")
		if _, err := os.Stat(bootKernel); errors.Is(err, os.ErrPermission) {
			check(false, "ESP kernel", bootKernel+" (permission denied; run with sudo)")
		} else {
			kernelOK := false
			if caErr == nil && filesEqual(storedVmlinuz, bootKernel) && nonEmptyFile(bootInitrd) && validType1Conf(boot, bootConf, ns, liveID) {
				extra, ok, sigErr := checkEFISignature(c, bootKernel)
				kernelOK = sigErr == nil && !extra && ok
			}
			check(kernelOK, "ESP kernel", bootKernel)
		}
	}

	// 14. sbctl tracking
	tracked, trackErr := sbctlTrackedOmarchyPaths(c)
	switch {
	case trackErr != nil:
		check(false, "sbctl tracking", trackErr.Error())
	case len(tracked) == 0:
		check(true, "sbctl tracking", "none of Omarchy's Secure Boot binaries are tracked by sbctl")
	default:
		check(false, "sbctl tracking",
			"tracked by sbctl (untrack with sbctl remove-file or re-run omarchy-boot-secure enable --yes): "+strings.Join(tracked, ","))
	}

	// 15. mkinitcpio sbctl hook
	if _, err := os.Stat(c.UsrSBCTLPost); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			check(true, "mkinitcpio sbctl hook", "not installed")
		} else {
			check(false, "mkinitcpio sbctl hook", err.Error())
		}
	} else {
		guard := filepath.Join(c.InitcpioPostDir, "sbctl")
		if isSBCTLPostGuarded(c) {
			check(true, "mkinitcpio sbctl hook", fmt.Sprintf("guarded (%s skips Omarchy-signed kernels)", guard))
		} else if err := checkSBCTLPostGuardWritable(c); err != nil {
			check(false, "mkinitcpio sbctl hook", err.Error())
		} else {
			check(false, "mkinitcpio sbctl hook", fmt.Sprintf("unguarded (%s would re-sign kernels on rebuild; run omarchy-boot-secure guard-sbctl)", c.UsrSBCTLPost))
		}
	}

	if failed {
		return &exitError{code: 1}
	}
	return nil
}
