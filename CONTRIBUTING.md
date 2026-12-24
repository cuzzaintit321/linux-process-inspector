# Contributing

Thank you for your interest in `linux-process-inspector`.

> **Licensing note:** This repository contains original proprietary material licensed under [LICENSE](LICENSE). Before submitting code or redistributing modifications, please ensure your contribution complies with the repository licensing terms and applicable GitHub Terms of Service.

## Prerequisites

- Linux with `/proc` (or test fixtures)
- `gcc` or `clang` supporting C11
- GNU `make`
- `python3` (standard library only, used by CLI tests)
- Optional static checks: `shellcheck`, `cppcheck`

## Development Workflow

1. Create a feature or fix branch from `main`.
2. Build and run the full local suite:

   ```bash
   make clean test
   make sanitize
   bash -n publish.sh
   ```

3. If editing C sources or headers:
   - Follow ISO C11 (`-std=c11`) with zero warnings under `-Wall -Wextra -Wpedantic -Wformat=2 -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-qual -Wwrite-strings -Werror`.
   - Avoid unbounded string/input functions (`strcpy`, `strcat`, `sprintf`, `gets`, `sscanf` without exact width/trailing validation).
   - Add corresponding unit tests in [`tests/test_inspector.c`](tests/test_inspector.c) and CLI fixture tests in [`tests/test_cli.py`](tests/test_cli.py).
4. Verify no build artifacts (`build/`) or temporary reports are staged before committing.

## Pull Requests

- Keep changes focused and small.
- Describe what changed, why, and which tests/sanitizers passed.
- Ensure all GitHub Actions checks in [`.github/workflows/checks.yml`](.github/workflows/checks.yml) pass before requesting review.
