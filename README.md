# omarchy-boot-secure

Opt-in Secure Boot setup, teardown, and posture verification for Omarchy on x86_64 and aarch64.

## Usage

Do not download or execute a standalone copy of this binary directly.

Install the `omarchy-boot-secure` package in Omarchy instead:

- `omarchy-boot-secure --check-hardware` — verify UEFI, model support, TPM 2.0 (SHA-256 PCR bank), hardware IOMMU, and DKMS absence before switching off Limine; does not require `systemd-boot`, signing tools, or the Root CA, and runs without root unless listing `/sys/firmware/acpi/tables` or reading ACPI `IORT` tables or `/var/lib/dkms` is denied by permissions
- `omarchy-boot-secure --check` — run full preflight (hardware checks plus active `systemd-boot`, signing tools, Root CA, and stored boot images)
- `omarchy-boot-secure enable [--yes]` / `disable [--yes] [--force]` / `status` / `--version`

## Requirements

- Hardware check (`--check-hardware`): x86_64 or aarch64 UEFI machine with TPM 2.0 (active SHA-256 PCR bank), hardware IOMMU (Intel VT-d, AMD-Vi, or ARM SMMU), and no active DKMS modules; root is only needed if `/sys/firmware/acpi/tables`, an ACPI `IORT` table, or `/var/lib/dkms` is unreadable by the caller
- Full setup and `--check`: active `systemd-boot` (`phase=active`), `sbctl`, `sbverify` (`sbsigntools`), `efibootmgr`, `omarchy-boot-sync`, and the Omarchy Secure Boot Root CA at `/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.{der,pem}`

## Firmware differences

- Firmware without `dbDefault` and `KEKDefault`: `enable` keeps the maker's own `db` and `KEK` certificates and prints their names (not on ASUS and Gigabyte)
- Firmware that write-protects `PK` while Secure Boot is off (Samsung Galaxy Book4 Edge 16): `enable` enrolls `db` and `KEK`, then asks you to turn Secure Boot on in the firmware settings, which puts the maker's `PK` back

## Build and test

Standard library only; no external Go dependencies.

```sh
go test -race -shuffle=on ./...
go build -ldflags "-X main.version=0.1.0" -o omarchy-boot-secure .
```

## License

MIT. See [LICENSE](LICENSE).
