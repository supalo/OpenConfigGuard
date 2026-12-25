"""Dependency-free configuration scanner. Findings never include setting values."""
from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 1_000_000
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", "vendor", ".tox", ".mypy_cache", ".pytest_cache"}
SAMPLE_MARKERS = (".example", ".sample", ".template")
ASSIGN = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
SECRET = re.compile(r"(?:^|_)(?:password|passwd|secret|token|api_key|private_key|access_key)(?:_|$)", re.I)
PLACEHOLDER = re.compile(r"^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{.*\}\}|(?:your|example|sample|dummy|placeholder|replace|change)[_ -].*|(?:changeme|replace_me|todo|xxx+|\*+))$", re.I)

@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str

def parse_env(text: str) -> dict[str, tuple[str, int]]:
    """Parse single-line dotenv assignments; do not expand variables or execute content."""
    entries = {}
    for line, raw in enumerate(text.splitlines(), 1):
        match = ASSIGN.match(raw.strip())
        if not match:
            continue
        key, value = match.groups()
        value = value.strip()
        if value.startswith(("'", '"')):
            quote = value[0]
            closing = re.match(r"^" + re.escape(quote) + r"((?:\\.|[^" + re.escape(quote) + r"\\])*)" + re.escape(quote) + r"(?:\s*#.*)?$", value)
            if closing:
                value = closing.group(1)
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
            if value.startswith("#"):
                value = ""
        entries[key] = (value, line)
    return entries

def flatten(data, prefix=""):
    if isinstance(data, dict):
        for key, value in data.items():
            yield from flatten(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            yield from flatten(value, f"{prefix}[{index}]")
    elif isinstance(data, (str, bool, int, float)):
        yield prefix, str(data), 0

def is_sample(path: Path) -> bool:
    return any(marker in path.name.lower() for marker in SAMPLE_MARKERS)

def looks_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.fullmatch(value.strip()))

def check(path: str, key: str, value: str, line: int, sample: bool = False):
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    normalized = re.sub(r"[^a-zA-Z0-9]+", "_", normalized).lower()
    truth = value.strip().lower()
    if value and SECRET.search(normalized) and not looks_placeholder(value):
        yield Finding(path, line, "OCG001", "high", "Possible hardcoded credential; replace with a secret reference and verify exposure.")
    if not sample and (normalized == "debug" or normalized.endswith("_debug")) and truth in {"true", "1", "yes", "on"}:
        yield Finding(path, line, "OCG002", "medium", "Debug mode is enabled; disable it for production.")
    if not sample and (normalized.endswith(("verify_ssl", "verify_tls", "tls_verify", "ssl_verify", "reject_unauthorized"))) and truth in {"false", "0", "no", "off"}:
        yield Finding(path, line, "OCG003", "high", "TLS certificate verification appears disabled.")
    if not sample and normalized.endswith(("allow_insecure", "insecure_skip_verify")) and truth in {"true", "1", "yes", "on"}:
        yield Finding(path, line, "OCG003", "high", "An insecure connection option is enabled.")

def config_files(root: Path):
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS and not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            if name == ".env" or name.startswith(".env.") or path.suffix.lower() in {".json", ".toml"}:
                yield path

def read_config(path: Path) -> str:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("File exceeds 1 MB scan limit.")
    return path.read_text(encoding="utf-8")

def scan(root: Path, required: bool = False, env_file: str = ".env", template: str = ".env.example"):
    root = root.resolve()
    if not root.is_dir():
        raise ValueError("Scan root must be a directory.")
    findings = []
    for path in config_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            text = read_config(path)
            if path.name == ".env" or path.name.startswith(".env."):
                items = [(k, v, line) for k, (v, line) in parse_env(text).items()]
            elif path.suffix.lower() == ".toml":
                items = flatten(tomllib.loads(text))
            else:
                items = flatten(json.loads(text))
            for key, value, line in items:
                findings.extend(check(relative, key, value, line, is_sample(path)))
        except (OSError, UnicodeError, ValueError, RecursionError):
            findings.append(Finding(relative, 0, "OCG005", "medium", "Configuration could not be read or parsed; inspect it manually."))
    if required:
        def local_file(name):
            path = root / name
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError("Environment paths must be regular files within the scan root.")
            return path
        example, actual = local_file(template), local_file(env_file)
        if not example.is_file():
            raise ValueError("Required-variable template not found.")
        expected = parse_env(read_config(example))
        current = parse_env(read_config(actual)) if actual.is_file() else {}
        for key, (_, line) in expected.items():
            val = current.get(key, ("", 0))[0]
            if not val.strip() or looks_placeholder(val):
                findings.append(Finding(example.relative_to(root).as_posix(), line, "OCG004", "high", f"Required variable {key} is missing, blank or a placeholder in the selected environment file."))
    return sorted(findings)
