"""Check shipped TOML files with the matching Floo binary, without networking."""
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def check_template(path, binaries, scratch):
    role = path.name[:5]
    if role not in ("flooc", "floos"):
        raise AssertionError(f"Unknown template role for {path}")

    def validate(config):
        return subprocess.run([binaries / role, "--check", config],
                              capture_output=True, text=True, timeout=5)

    original = validate(path)
    if original.returncode != 1 or "DefaultCredentials" not in original.stderr:
        raise AssertionError(f"{path} must fail because of placeholder credentials")

    # Keep endpoints, services and tuning unchanged. Only replace credentials.
    text = path.read_text(encoding="utf-8")
    for key in ("psk", "token"):
        pattern = rf"""(?m)^([ \t]*{key}[ \t]*=[ \t]*)(["'])REPLACE_\w+\2"""
        text, replaced = re.subn(pattern, rf'\1"{secrets.token_hex(32)}"', text)
        if replaced != 1:
            raise AssertionError(f"{path} needs one {key} placeholder")
    candidate = scratch / path.name
    candidate.write_text(text, encoding="utf-8")
    result = validate(candidate)
    if result.returncode != 0:
        raise AssertionError(f"Invalid template {path}\n{result.stderr}")


def check_examples(bin_dir=None):
    binaries = Path(bin_dir or os.environ.get("FLOO_BIN_DIR", ROOT / "zig-out/bin"))
    count = 0
    with tempfile.TemporaryDirectory(prefix="floo-examples-") as tmp:
        for folder in ("configs", "examples"):
            paths = sorted((ROOT / folder).rglob("*.toml"))
            if not paths:
                raise AssertionError(f"No templates in {folder}")
            for path in paths:
                check_template(path, binaries, Path(tmp))
            count += len(paths)
    print(f"[ok] {count} templates reject placeholders and pass --check with test credentials")


if __name__ == "__main__":
    check_examples()
