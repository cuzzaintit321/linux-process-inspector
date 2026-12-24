# Linux Process Inspector

[![Checks](https://github.com/cuzzaintit321/linux-process-inspector/actions/workflows/checks.yml/badge.svg)](https://github.com/cuzzaintit321/linux-process-inspector/actions/workflows/checks.yml)

![linux-process-inspector project banner](docs/project-banner.webp)

A read-only **C11** command-line utility that reads Linux `/proc` process status files, sorts processes by resident memory/PID/name, filters by name or UID, and prints a sanitized terminal table or ASCII-safe JSON.

The application itself is pure C11 with zero external C dependencies; a Python 3 standard-library test harness exercises the compiled binary alongside native C assertions.

## Engineering Overview

Designed for interpreting kernel-provided procfs records into deterministic table or JSON output without modifying system state. Transient processes, permission boundaries, and kernel threads lacking `VmRSS` are first-class parts of the operating model. See [Architecture](docs/ARCHITECTURE.md) for the data flow, parser bounds, and threat model.

**Repository Map**

- [`src/`](src) — C11 implementation (`main.c`, `inspector.c`, `inspector.h`).
- [`tests/`](tests) — Native C unit suite (`test_inspector.c`) and Python stdlib CLI integration suite (`test_cli.py`).
- [`Makefile`](Makefile) — Hardened build, test, sanitizer, and `install`/`uninstall` targets.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Component boundaries and security design.
- [`SECURITY.md`](SECURITY.md) — Hardening controls and vulnerability reporting policy.

## Build, Install, and Run

Requires Linux, `gcc` or `clang`, and GNU `make`.

```bash
# Build
make

# Optional user-local install without sudo
make install PREFIX="$HOME/.local"
```

No Python runtime is needed to use the compiled binary (`Python 3` is used only by `tests/test_cli.py`). No network connections, external C libraries, or elevated privileges are used.

```bash
./build/process-inspector --sort rss --limit 15
./build/process-inspector --sort pid --uid "$(id -u)"
./build/process-inspector --name firefox --sort name
./build/process-inspector --json --limit 10
```

### CLI Options

| Option | Default | Description |
| --- | --- | --- |
| `--sort rss\|pid\|name` | `rss` | Sort by resident memory descending, numeric PID ascending, or bytewise name ascending |
| `--limit N` | `25` | Maximum rows shown (`1`–`10000`) |
| `--name TEXT` | *(none)* | Case-sensitive substring match against kernel `Name:` |
| `--uid UID` | *(none)* | Exact numeric match against first (real) UID in `Uid:` |
| `--json` | off | Emit structured ASCII-safe JSON instead of a terminal table |
| `--proc-root PATH` | `/proc` | Alternative trusted procfs mount or test fixture root |
| `-h`, `--help` | — | Print usage summary and exit `0` |

Name matching filters against `/proc/<pid>/status`'s **Name** field (the kernel task name, not the full command line). UID refers to the first (real) UID reported in `Uid:`.

## Output and Exit Codes

| Field | Meaning |
| --- | --- |
| `PID` | Numeric process ID |
| `UID` | Real numeric user ID |
| `Name` | Kernel process name (`255`-byte max) |
| `State` | Kernel state text, such as `S (sleeping)` (`79`-byte max) |
| `RSS KiB` | Resident memory from `VmRSS`; `-` (table) or `null` (JSON) when absent |

Default sorting is `rss` descending with `pid` ascending as a deterministic tie-breaker; processes without `VmRSS` sort last. `--sort pid` sorts numerically ascending; `--sort name` sorts bytewise ascending with `pid` tie-breaking. An empty filter match is a valid empty result.

Example `--json` output:

```json
{"schema_version":1,"matched":1,"shown":1,"skipped":0,"scan_capped":false,"name_encoding":"proc bytes escaped as Latin-1 code points","processes":[{"pid":2,"uid":1000,"name":"database","state":"S (sleeping)","rss_kib":8192}]}
```

This is a **one-shot, best-effort snapshot**. Reading multiple process files is not atomic: processes may exit, change state, or reuse IDs during inspection. Inaccessible, missing, non-regular, or malformed `status` files count as skipped. Skipped counts apply before filters, so unrelated inaccessible processes can cause a filtered run to exit `1`.

| Exit | Meaning |
| --- | --- |
| `0` | Enumeration completed without skipped numeric entries or scan cap |
| `1` | Output produced, but some numeric entries were skipped or scan cap reached |
| `2` | Invalid options, unreadable root, allocation/enumeration error, or output failure (`ENOSPC`/`EPIPE`) |

## Security, Accuracy, and Privacy

- **Read-only isolation**: Opens only `<proc-root>` and `<proc-root>/<pid>/status` with `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`, and `O_NONBLOCK`, then verifies `S_ISREG` via `fstat()`. Never reads `cmdline`, `environ`, open FDs, or process memory, and never sends signals.
- **Bounds & parser safety**: Caps scanned numeric PID entries at `100,000`, status lines at `4,096` bytes and `4,096` lines, rejects embedded NUL bytes and duplicate keys, validates exact `Uid:` / `VmRSS:` tokens without truncation traps, and checks `SIZE_MAX` multiplication bounds on array growth.
- **Output & signal safety**: Terminal output replaces non-printable ASCII and high/C1 control bytes with `?` to prevent escape sequence injection. JSON escapes quotes, backslashes, control characters, and high bytes as ASCII `\u00xx` sequences. `SIGPIPE` is ignored so closed pipes exit `2` cleanly after freeing memory.
- **Hardened binary**: Compiled with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`, `-pie`, Full RELRO (`-Wl,-z,relro,-z,now`), and non-executable stack (`-Wl,-z,noexecstack`).
- **RSS semantics**: RSS is resident memory, **not CPU utilization** and not unique physical memory. Shared pages can be counted across multiple processes, kernel accounting is approximate, and kernel threads lacking `VmRSS` are reported as `-`/`null` rather than fake zeroes.
- **Privacy**: Process names and UIDs can reveal user activity; review outputs before sharing. Store local captures in gitignored `reports/` with restrictive file permissions.

## Tests and Sanitizers

```bash
make clean test
make sanitize
```

- **Native C suite** ([`tests/test_inspector.c`](tests/test_inspector.c)): Covers numeric bounds/overflow, `read_status` parsing, missing `VmRSS`, `0 kB` RSS, CRLF handling, field length truncation, oversized lines, excessive line counts, embedded NUL bytes, duplicate keys, >31-char `Uid:` truncation rejection, deterministic sorting, and JSON byte escaping.
- **Python CLI suite** ([`tests/test_cli.py`](tests/test_cli.py)): 16 integration tests executed under `python3 -W error::ResourceWarning` covering `--help`/`-h`, sorting/filtering/limit boundaries, symlinked roots and PIDs, non-directory PIDs, FIFO non-blocking refusal, embedded NUL/duplicate/oversized status rejection, terminal/JSON escaping, broken pipe (`EPIPE`) & `/dev/full` (`ENOSPC`) exit `2` handling, and a live `/proc` smoke test.
- **Strict compilation & CI**: Builds with `-std=c11 -Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-qual -Wwrite-strings -Werror`. `make sanitize` runs the full C + Python suite under AddressSanitizer and UndefinedBehaviorSanitizer. [`.github/workflows/checks.yml`](.github/workflows/checks.yml) verifies GCC and Clang builds, ELF hardening properties, `make install`, sanitizers, `shellcheck`, and `cppcheck`.

After sanitizer testing, run `make clean all` to restore the optimized hardened build.

## Publish to GitHub

With the GitHub CLI signed in on a fresh non-git directory:

```bash
bash publish.sh
```

It exits safely if `.git` or the remote repository already exists.

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
