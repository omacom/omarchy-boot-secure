# omarchy-boot-secure

Opt-in Secure Boot setup, teardown, and posture verification for Omarchy on x86_64.

## Usage

Do not download or execute a standalone copy of this binary directly.

Install the `omarchy-boot-secure` package in Omarchy instead.

## Requirements

- x86_64 UEFI machine running `systemd-boot` (`phase=active`)
- TPM 2.0 (with an active SHA-256 PCR bank) and hardware IOMMU (Intel VT-d or AMD-Vi)
- `sbctl`, `sbverify` (`sbsigntools`), `efibootmgr`, and `omarchy-boot-sync`
- Omarchy Secure Boot Root CA at `/usr/share/omarchy/default/boot/omarchy-secure-boot-ca.{der,pem}`

## Build and test

Standard library only; no external Go dependencies.

```sh
go test -race -shuffle=on ./...
go build -ldflags "-X main.version=0.1.0" -o omarchy-boot-secure .
```

## License

MIT. See [LICENSE](LICENSE).
