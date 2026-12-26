# Security

## Reporting a vulnerability

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/omacom/omarchy-boot-secure/security/advisories/new),
not in a public issue. Fixes ship as a new release.

## Trust model

`omarchy-boot-secure` verifies both the DER and PEM Omarchy Secure Boot Root
CA files against its pinned SHA-256 fingerprint before reading or writing
UEFI Secure Boot state. It never accepts an unpinned Root CA unless
`OMARCHY_BOOT_CA_SHA256` is explicitly set for lab testing.

In Setup Mode, it publishes and verifies signed `systemd-boot` Type 1 entries
before enrolling keys so power loss never leaves an unsigned entry active. In
User Mode (where firmware may already be enforcing existing `sbctl` keys), it
appends Omarchy's Root CA to `db` first so a refused or failed enrollment
never overwrites an active owner-signed loader. In both modes, it backs up
existing Secure Boot efivars with sequential reads and refuses to overwrite an
existing `/etc/initcpio/post/sbctl` hook that lacks the managed marker.

Setup Mode enrollment uses `sbctl` for UEFI ownership (`PK`, `KEK`, and its
local `db` certificate alongside Omarchy's Root CA). Per TCG PC Client PFP
1.06 §3.3.4.8, PCR 7 measures the full contents of `SecureBoot`, `PK`, `KEK`,
`db`, and `dbx` before the separator, while per-image
`EV_EFI_VARIABLE_AUTHORITY` events record the certificate that verified each
booted binary. Enrolling local `sbctl` keys therefore changes PCR 7 on every
machine and invalidates existing PCR 7-bound TPM unlocks (such as BitLocker or
`systemd-cryptenroll --tpm2-pcrs=7`); verifiers replay the TPM event log and
check the authority events rather than comparing against a static PCR 7
digest. `omarchy-boot-secure status` reads the kernel TPM event log to
inspect all PCR 7 `EV_EFI_VARIABLE_AUTHORITY` measurements for `db`: it
requires Omarchy's Root CA, fails on `Microsoft Option ROM UEFI CA 2023`, the
local `sbctl` `db` key, or any non-X.509/hash or unnamed certificate entry,
quietly allows the other standard Microsoft UEFI CAs, and surfaces other named
X.509 certificates (such as OEM Option ROM CAs on laptops and ARM hardware) in
its `PASS` detail without false-failing working systems. UEFI `dbx` updates
remain managed by `fwupd`.

## Releases

Every release is built reproducibly by this repository's release workflow on
GitHub's hosted runners, with build provenance and SBOM attestations and a
keyless cosign signature over `checksums.txt`.
