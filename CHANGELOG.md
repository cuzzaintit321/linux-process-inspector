# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security & Hardening
- Replaced `sscanf` parsing in `read_status()` with bounded token validation (`parse_uid_line`, `parse_vmrss_line`) to reject >31-digit truncation traps and trailing field garbage.
- Added embedded NUL-byte detection, duplicate key rejection (`Name`, `State`, `Uid`, `VmRSS`), and a 4,096-line DoS cap (`MAX_STATUS_LINES`) in `read_status()`.
- Configured `SIGPIPE` to `SIG_IGN` so broken output pipes exit cleanly with code `2` and zero leaked allocations.
- Added `SIZE_MAX` multiplication overflow checks on process array growth, `dirfd()` usage after `fdopendir()`, `fflush(stdout)` checks on `--help`, and `snprintf` truncation checks (removing `strcpy`).
- Enabled compiler and linker hardening flags in `Makefile` (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`, `-pie`, Full RELRO, NX stack) plus strict warning flags (`-Wformat=2`, `-Wconversion`, `-Wsign-conversion`, `-Wshadow`, `-Wstrict-prototypes`, `-Wmissing-prototypes`).
- Added `install` and `uninstall` targets to `Makefile` and hardened directory handling in `publish.sh`.

### Testing & CI
- Expanded [`tests/test_inspector.c`](tests/test_inspector.c) with NUL-byte, oversized line, excessive line count, duplicate key, `Uid:` truncation, CRLF, long field truncation, `compare_name`, and NULL-safety assertions.
- Expanded [`tests/test_cli.py`](tests/test_cli.py) to 16 tests covering `--help`/`-h`, `--uid 0`, `--limit` boundaries, FIFO non-blocking refusal, symlinked `--proc-root` and numeric file refusal, broken pipe (`EPIPE`), `/dev/full` (`ENOSPC`), C1 control byte escaping, and live `/proc` smoke checks under `python3 -W error::ResourceWarning`.
- Upgraded [`.github/workflows/checks.yml`](.github/workflows/checks.yml) with GCC + Clang matrix builds, ELF hardening verification, install/smoke tests, ShellCheck, and `cppcheck`.

### Documentation
- Added [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`CHANGELOG.md`](CHANGELOG.md).
- Updated [`README.md`](README.md) with CI status badge, CLI option reference, JSON schema example, architecture links, and updated build/test instructions.

## [2026-12-14]

- Detect buffered output failures (`fflush(stdout)` / `ferror(stdout)`) before returning success (`285c42b`).
- Added proprietary copyright notice in [`LICENSE`](LICENSE) and commercial licensing terms in [`README.md`](README.md).
- Initial C11 process inspector release with `/proc` parsing, RSS/PID/name sorting, UID/name filters, JSON output, unit/CLI tests, and sanitizer support (`974f276`).
