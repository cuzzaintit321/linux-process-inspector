# Security Policy

## Scope and Security Design

`linux-process-inspector` is a read-only diagnostic CLI utility written in C11. Its design intentionally limits exposure:

- **Least privilege & read-only access**: Reads only `/proc/<pid>/status` (or `--proc-root`). Never inspects command lines, environment variables, open file descriptors, or process memory, and never sends signals. Do not run with elevated privileges or setuid bits.
- **Filesystem & symlink protections**: Opens directories and `status` files with `O_NOFOLLOW`, `O_CLOEXEC`, `O_DIRECTORY`, and `O_NONBLOCK`, followed by `fstat()` `S_ISREG` verification.
- **Parser & memory bounds**: Enforces strict ASCII base-10 validation, rejects embedded NUL bytes and duplicate `status` keys, caps `status` lines at 4,096 bytes and 4,096 lines, bounds dynamic allocation growth against `SIZE_MAX` overflow, and caps scanned PID entries at 100,000.
- **Output safety**: Neutralizes terminal control characters (including C0 and C1 sequences), escapes JSON output to ASCII, handles `SIGPIPE` cleanly, and checks `fflush(stdout)` / `ferror(stdout)` before exit.
- **Binary hardening**: Compiled with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`, `-pie`, Full RELRO (`-Wl,-z,relro,-z,now`), and non-executable stack (`-Wl,-z,noexecstack`), and tested under AddressSanitizer and UndefinedBehaviorSanitizer.

## Supported Versions

Security updates target the `main` branch.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

1. Open a private security advisory on GitHub via the repository's **Security -> Advisories -> Report a vulnerability** page, or
2. Contact the maintainer via [jasonpauledwards.com](https://jasonpauledwards.com/).

Include reproduction steps, affected commit/version, compiler/OS details, and any proof-of-concept fixture inputs. Reports are reviewed promptly, and validated fixes are verified with unit tests and sanitizer builds.
