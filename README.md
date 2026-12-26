# omarchy-boot-secure

Opt-in Secure Boot setup, teardown, and posture verification for Omarchy on x86_64 and aarch64.

## Usage

Do not download or execute a standalone copy of this binary directly.

Install the `omarchy-boot-secure` package in Omarchy instead:

- `omarchy-boot-secure --check-hardware` — verify UEFI, model support, TPM 2.0 (active SHA-256 or SHA-1 PCR bank), hardware IOMMU, and no active DKMS modules for installed Omarchy-signed kernels before switching off Limine; does not require `systemd-boot`, signing tools, or the Root CA, and runs without root unless listing `/sys/firmware/acpi/tables` or reading ACPI `IORT` tables or `/var/lib/dkms` is denied by permissions
- `omarchy-boot-secure --check` — run full preflight (hardware checks plus active `systemd-boot`, signing tools, Root CA, and stored boot images)
- `omarchy-boot-secure enable [--yes]` / `disable [--yes] [--force]` / `status` / `--version`

## Requirements

- Hardware check (`--check-hardware`): x86_64 or aarch64 UEFI machine with TPM 2.0 (active SHA-256 or SHA-1 PCR bank), hardware IOMMU (Intel VT-d, AMD-Vi, or ARM SMMU), and no active DKMS modules for installed Omarchy-signed kernels (`linux-omarchy`, `linux-omarchy-eevdf`, `linux-omarchy-muqss`, `linux-omarchy-aarch64`); DKMS builds for other kernels are ignored, and a known `*-dkms` package is accepted when the signed `linux-omarchy*` replacement module package is installed for every installed signed kernel variant. Root is only needed if `/sys/firmware/acpi/tables`, an ACPI `IORT` table, or `/var/lib/dkms` is unreadable by the caller
- Full setup and `--check`: active `systemd-boot` (`phase=active`), `sbctl`, `sbverify` (`sbsigntools`), `efibootmgr`, `omarchy-boot-sync`, and the Omarchy Secure Boot Root CA at `/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.{der,pem}`

## Build and test

Standard library only; no external Go dependencies.

```sh
go test -race -shuffle=on ./...
go build -ldflags "-X main.version=0.1.0" -o omarchy-boot-secure .
```

## License

MIT. See [LICENSE](LICENSE).
