# SigmaOS-osquery

> SigmaOS-osquery CLI — front-end over the `SigmaOS_osquery` integration library

OSQuery-style endpoint visibility for SigmaOS: run SQL-ish queries over
system state (processes, packages, users, config) and emit JSON.

## Details

- **Kind:** binary + library (`SigmaOS-osquery` / `SigmaOS_osquery`)
- **Language:** Rust
- **Maturity:** implemented — see `COMPONENT.toml`
- **License:** GPL-3.0-or-later

## Build & Test

```sh
cargo build --release
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Usage

```sh
sigmaos-osquery <query|status|config|logs|version> [sql]
sigmaos-osquery --json    # JSON output
sigmaos-osquery --help
```

`query` evaluates the supported table set; `present`/`absent` assertions
support compliance-style checks.

## See Also

- [SigmaOS-security-scanners](https://github.com/AaryanSinghChauhan09/SigmaOS-security-scanners)
- [SigmaOS-audit](https://github.com/AaryanSinghChauhan09/SigmaOS-audit)
