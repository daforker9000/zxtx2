import subprocess
import sys
from pathlib import Path


def run_cli(*args: str, input_bytes: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "zxtx.cli", *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def test_cli_write_accepts_stdin_and_read_writes_file(tmp_path: Path):
    source = (b"stdin-chunked-data\n" * 4096) + b"tail"
    zxtx_path = tmp_path / "stdin_in.zxtx"
    restored_path = tmp_path / "restored.bin"

    write_result = run_cli(
        "write",
        "-",
        str(zxtx_path),
        "--compression",
        "1",
        "--cipher",
        "0",
        input_bytes=source,
    )
    assert write_result.returncode == 0, write_result.stderr.decode(
        "utf-8", errors="replace"
    )

    read_result = run_cli(
        "read",
        str(zxtx_path),
        str(restored_path),
        "--compression",
        "1",
        "--cipher",
        "0",
    )
    assert read_result.returncode == 0, read_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert restored_path.read_bytes() == source


def test_cli_read_dash_output_is_binary_exact(tmp_path: Path):
    source = bytes(range(256)) * 128
    source_path = tmp_path / "source.bin"
    zxtx_path = tmp_path / "source.zxtx"
    source_path.write_bytes(source)

    write_result = run_cli("write", str(source_path), str(zxtx_path))
    assert write_result.returncode == 0, write_result.stderr.decode(
        "utf-8", errors="replace"
    )

    read_result = run_cli("read", str(zxtx_path), "-")
    assert read_result.returncode == 0, read_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert read_result.stdout == source


def test_cli_write_dash_output_and_read_dash_input_roundtrip(tmp_path: Path):
    source = (b"pipe-roundtrip\x00\xff" * 2048) + b"done"

    write_result = run_cli("write", "-", "-", "--compression", "1", input_bytes=source)
    assert write_result.returncode == 0, write_result.stderr.decode(
        "utf-8", errors="replace"
    )
    zxtx_blob = write_result.stdout
    assert len(zxtx_blob) > 0

    read_result = run_cli("read", "-", "-", "--compression", "1", input_bytes=zxtx_blob)
    assert read_result.returncode == 0, read_result.stderr.decode(
        "utf-8", errors="replace"
    )
    assert read_result.stdout == source
