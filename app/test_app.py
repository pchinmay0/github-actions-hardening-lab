"""Unit tests for the artifact integrity verification CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.app import compute_sha256, generate_manifest, main, verify_manifest


def test_compute_sha256_matches_known_digest(tmp_path: Path) -> None:
    sample = tmp_path / "hello.txt"
    sample.write_bytes(b"hello world\n")
    expected = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"
    assert compute_sha256(sample) == expected


def test_compute_sha256_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        compute_sha256(tmp_path / "does-not-exist.bin")


def test_generate_and_verify_manifest_roundtrip(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    artifact_a = dist_dir / "package.tar.gz"
    artifact_b = dist_dir / "notes.txt"
    artifact_a.write_bytes(b"binary-payload")
    artifact_b.write_text("release notes", encoding="utf-8")

    manifest = generate_manifest([artifact_a, artifact_b], base_dir=tmp_path)
    assert set(manifest.keys()) == {"dist/notes.txt", "dist/package.tar.gz"}
    assert verify_manifest(manifest, base_dir=tmp_path) == []


def test_verify_manifest_detects_tampering_and_missing(tmp_path: Path) -> None:
    target = tmp_path / "artifact.bin"
    target.write_bytes(b"original")
    manifest = generate_manifest([target], base_dir=tmp_path)

    target.write_bytes(b"tampered")
    manifest["missing.bin"] = "0" * 64

    errors = verify_manifest(manifest, base_dir=tmp_path)
    assert len(errors) == 2
    assert any("Checksum mismatch" in err for err in errors)
    assert any("Missing artifact" in err for err in errors)


def test_verify_manifest_blocks_path_traversal(tmp_path: Path) -> None:
    manifest = {"../escape.txt": "0" * 64}
    errors = verify_manifest(manifest, base_dir=tmp_path)
    assert errors == ["Path traversal blocked: ../escape.txt"]


def test_cli_generate_and_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "build.whl"
    sample.write_bytes(b"wheel-bytes")
    manifest_file = tmp_path / "manifest.json"

    exit_code = main(
        [
            "generate",
            "--base-dir",
            str(tmp_path),
            "--output",
            str(manifest_file),
            str(sample),
        ]
    )
    assert exit_code == 0
    loaded = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert "build.whl" in loaded

    verify_code = main(["verify", "--base-dir", str(tmp_path), str(manifest_file)])
    assert verify_code == 0
    captured = capsys.readouterr()
    assert "Verified 1 artifact(s) successfully." in captured.out
