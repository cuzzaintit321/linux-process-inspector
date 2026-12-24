# Architecture

## Overview

`linux-process-inspector` is a single-binary, read-only C11 systems utility that enumerates numeric process entries under a `/proc` root, parses kernel `status` metadata, applies optional filters and deterministic sorting, and emits either a sanitized terminal table or ASCII-safe JSON.

## Data Flow

```mermaid
flowchart LR
    CLI["CLI Parser (main.c)"] --> Sig["SIGPIPE Ignore Handler"]
    Sig --> OpenRoot["open(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)"]
    OpenRoot --> DirScan["readdir() numeric PID entries <= 100,000"]
    DirScan --> OpenProc["openat(dir_fd, pid, O_DIRECTORY | O_NOFOLLOW)"]
    OpenProc --> OpenStatus["openat(proc_fd, status, O_NOFOLLOW | O_NONBLOCK)"]
    OpenStatus --> StatCheck["fstat() verify S_ISREG"]
    StatCheck --> Parser["read_status() (inspector.c)"]
    Parser --> Filter["UID / Name Substring Filters"]
    Filter --> Sort["qsort() (rss | pid | name)"]
    Sort --> Render["Terminal Table or JSON Output"]
    Render --> Flush["fflush() + ferror() check"]
```

## Module Responsibilities

- [`src/inspector.h`](../src/inspector.h) — Public `Process` model (`pid`, `uid`, `rss_kib`, `has_rss`, `name`, `state`), buffer bounds (`INSPECTOR_MAX_NAME`, `INSPECTOR_MAX_STATE`), and parser/comparator/JSON APIs.
- [`src/inspector.c`](../src/inspector.c) — Pure ISO C11 parsing and formatting library:
  - `parse_number`: Locale-independent strict ASCII base-10 integer parser with `strtoull` overflow detection.
  - `read_status`: Bounded line-by-line parser enforcing `MAX_STATUS_LINE` (4096 bytes), `MAX_STATUS_LINES` (4096 lines), embedded NUL-byte rejection, duplicate-field rejection (`Name`, `State`, `Uid`, `VmRSS`), exact whitespace-delimited token bounds for `Uid` (1–4 fields) and `VmRSS` (`<uint> kB`), and safe truncation for `Name`/`State`.
  - `compare_rss`, `compare_pid`, `compare_name`: Total-order comparators using `pid` ascending as a deterministic tie-breaker; processes lacking `VmRSS` sort after processes with RSS data.
  - `json_string`: ASCII-only RFC 8259 string encoder escaping quotes, backslashes, control characters (`< 0x20`), `0x7f`, and high bytes (`>= 0x80`) as `\u00xx`.
- [`src/main.c`](../src/main.c) — POSIX process entry point:
  - Configures `SIGPIPE` to `SIG_IGN` via `sigaction` so closed pipes propagate through `ferror(stdout)` and trigger clean heap cleanup and exit code `2`.
  - Validates CLI flags (`--sort`, `--limit`, `--name`, `--uid`, `--json`, `--proc-root`, `--help`/`-h`).
  - Uses `open()` + `fdopendir()` + `dirfd()` + `openat()` with `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`, and `O_NONBLOCK` (preventing named-pipe open hangs before `fstat()` verifies `S_ISREG`).
  - Dynamically grows the `Process` array with explicit `SIZE_MAX` multiplication overflow checks.
  - Sanitizes terminal output (`terminal_text`) by replacing non-printable ASCII and C1/high bytes with `?`.

## Security Boundaries and Threat Model

1. **Read-Only Scope**: Opens only `<proc-root>` and `<proc-root>/<pid>/status`. Never reads `cmdline`, `environ`, `fd/`, or process memory, and never sends signals.
2. **Symlink & Special-File Defenses**: `O_NOFOLLOW` rejects symlinked `--proc-root`, symlinked numeric PID directories, and symlinked `status` files. `O_NONBLOCK` + `fstat()` `S_ISREG` rejects FIFOs, sockets, and device nodes without blocking.
3. **Resource Bounds**: Scans at most 100,000 numeric PID entries per run, caps `--limit` at 10,000 rows, caps `status` lines at 4,096 bytes and 4,096 lines, and verifies allocation multiplication bounds.
4. **Output Integrity**: Terminal rendering prevents ANSI/CSI escape injection; JSON output uses ASCII-only `\u00xx` escaping; `fflush(stdout)` and `ferror(stdout)` failures return exit status `2`.
5. **Untrusted Parent Paths**: `O_NOFOLLOW` protects the final path component; `--proc-root` should point only to a trusted procfs mount or controlled test directory.

## Build & Hardening Model

The [`Makefile`](../Makefile) builds with C11 strict warnings (`-Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-qual -Wwrite-strings -Werror`) and binary hardening (`-fstack-protector-strong`, `-fPIE`, `-D_FORTIFY_SOURCE=2`, `-pie`, `-Wl,-z,relro,-z,now,-z,noexecstack`). The `sanitize` target validates both the C unit suite and Python CLI suite under AddressSanitizer and UndefinedBehaviorSanitizer.
