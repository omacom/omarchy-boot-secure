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

Before modifying firmware keys, it backs up existing Secure Boot efivars
(`PK`, `KEK`, `db`, and `dbx`) and refuses to overwrite an existing
`/etc/initcpio/post/sbctl` hook that lacks the managed marker. In Setup
Mode, it publishes signed `systemd-boot` Type 1 entries before enrolling
keys; in User Mode, it establishes Root CA trust in `db` before touching
ESP boot entries.

## Releases

Releases are cut as tagged source releases and built into Arch Linux packages by
`omarchy-pkgs`.
