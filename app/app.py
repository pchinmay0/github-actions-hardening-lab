"""Lightweight SHA-256 artifact integrity verification CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Iterable


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute the hexadecimal SHA-256 digest of a file."""
    if not file_path.is_file():
        raise FileNotFoundError(f"Artifact not found: {file_path}")

    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_manifest(paths: Iterable[Path], base_dir: Path | None = None) -> dict[str, str]:
    """Build a mapping of relative artifact paths to SHA-256 digests."""
    manifest: dict[str, str] = {}
    root = base_dir.resolve() if base_dir else None

    for path in sorted(paths):
        resolved = path.resolve()
        key = str(resolved.relative_to(root)) if root else path.name
        key = key.replace("\\", "/")
        manifest[key] = compute_sha256(resolved)

    return manifest


def verify_manifest(manifest: dict[str, str], base_dir: Path) -> list[str]:
    """Verify files in base_dir against an expected SHA-256 manifest.

    Returns a list of human-readable mismatch or missing-file errors.
    """
    errors: list[str] = []
    root = base_dir.resolve()

    for rel_path, expected_digest in manifest.items():
        target = (root / rel_path).resolve()
        if not target.is_relative_to(root):
            errors.append(f"Path traversal blocked: {rel_path}")
            continue
        if not target.is_file():
            errors.append(f"Missing artifact: {rel_path}")
            continue

        actual_digest = compute_sha256(target)
        if actual_digest != expected_digest.lower():
            errors.append(
                f"Checksum mismatch for {rel_path}: expected {expected_digest.lower()}, got {actual_digest}"
            )

    return errors


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="artifact-verify",
        description="Generate and verify SHA-256 checksum manifests for build artifacts.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_parser = subparsers.add_parser("generate", help="Generate a JSON manifest for files.")
    gen_parser.add_argument("--base-dir", type=Path, default=Path("."), help="Base directory.")
    gen_parser.add_argument("--output", type=Path, default=None, help="Optional output JSON file.")
    gen_parser.add_argument("files", nargs="+", type=Path, help="Files to hash.")

    ver_parser = subparsers.add_parser("verify", help="Verify files against a JSON manifest.")
    ver_parser.add_argument("--base-dir", type=Path, default=Path("."), help="Base directory.")
    ver_parser.add_argument("manifest", type=Path, help="Path to manifest JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "generate":
        manifest = generate_manifest(args.files, base_dir=args.base_dir)
        payload = json.dumps(manifest, indent=2, sort_keys=True)
        if args.output:
            args.output.write_text(payload + "\n", encoding="utf-8")
        else:
            print(payload)
        return 0

    if args.command == "verify":
        manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
        errors = verify_manifest(manifest_data, base_dir=args.base_dir)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"Verified {len(manifest_data)} artifact(s) successfully.")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
