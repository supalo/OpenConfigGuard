# OpenConfigGuard

**Catch common configuration risks before they reach production.**

OpenConfigGuard is a lightweight, local-first command-line tool for detecting potential hardcoded credentials, risky deployment settings, and missing environment variables. It is designed to fit into existing developer workflows without requiring a hosted service.

> **Project status:** Initial release (v0.1.0). This is a new project, not an established security scanner. Findings are heuristic and require review.

## Quick start

Requires Python 3.11 or newer. From a local checkout:

```bash
python -m openconfigguard examples
python -m unittest discover -s tests -v
```

Optional installation:

```bash
python -m pip install -e .
openconfigguard .
```

The tool has no third-party runtime dependencies.

## What it checks

| Rule | Description | Severity |
| --- | --- | --- |
| OCG001 | Possible hardcoded credentials in secret-like settings | High |
| OCG002 | Debug mode enabled | Medium |
| OCG003 | Insecure connection flags or disabled TLS verification | High |
| OCG004 | Missing, blank, or placeholder values from a dotenv template | High |
| OCG005 | Unreadable, oversized, or invalid structured configuration file | Medium |

Supported formats: single-line dotenv files (`.env` and `.env.*`), JSON and TOML. Common dependency and build directories, hidden directories, and symlinked files are skipped. Example/template settings are exempt from the debug and TLS checks, but still checked for possible credentials.

## Usage

Scan a project:

```bash
python -m openconfigguard /path/to/project
```

Compare `.env.example` against a local `.env` file. Every declared variable in the template is treated as required:

```bash
python -m openconfigguard . --check-required
```

Use different dotenv filenames and fail on medium severity findings:

```bash
python -m openconfigguard . --check-required --template .env.example --env-file .env.production --fail-on medium
```

Generate machine-readable JSON (setting values are never included):

```bash
python -m openconfigguard . --format json
```

Exit codes: `0` = no findings at or above the selected threshold; `1` = threshold met; `2` = command or input error. Default threshold is high; `--fail-on none` reports findings without failing.

## CI/CD

The included GitHub Actions workflow runs automated tests on Python 3.11, 3.12 and 3.13 and checks the safe examples. To scan your own application in CI after checking out the scanner alongside your application:

```yaml
- name: Scan configuration
  run: python -m openconfigguard /path/to/application --fail-on medium
```

Inject production secrets via your CI provider, not via committed environment files. Required-variable checks are optional and compare local files, not the actual process environment.

## Limitations

- This is a heuristic scanner, not a comprehensive secret detector or security audit.
- Development settings can be flagged because deployment context is not inferred.
- YAML, multiline dotenv values, environment interpolation, and repository history are not scanned.
- Structured configuration findings identify the file rather than an exact line.
- Files larger than 1 MB are reported as unscanned.
- Literal credentials in a local secret file may be flagged even if intentionally ignored by Git. Review findings without sharing sensitive files.

## Roadmap

- YAML support and framework-specific rules
- Configurable rule policies, exclusions and severity thresholds
- Better secret detection and exact structured-file locations
- Additional CI integrations and contributor documentation

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

Released under the [MIT License](LICENSE).
