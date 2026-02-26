import asyncio
import inspect
import sys
from pathlib import Path
from typing import Any, AsyncIterator, BinaryIO, Iterator, Optional

from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)

from zxtx.constants import CIPHER_METHOD, COMPRESSION_METHOD
from zxtx.dtypes import ZXTXBody, ZXTXHeader
from zxtx.parser import parse_zxtx_header, read_zxtx_file
from zxtx.signer import load_private_key, load_public_key
from zxtx.writer import write_zxtx_file

_py310 = sys.version_info.major == 3 and sys.version_info.minor == 10

if _py310:
    Self = "ZXTXFileHandle"
else:
    from typing import Self

_open = open


class ZXTXFileHandle:
    def __init__(
        self,
        path: Path | str,
        *,
        cipher: CIPHER_METHOD = CIPHER_METHOD.NONE,
        compression: COMPRESSION_METHOD = COMPRESSION_METHOD.NONE,
        certificate: Optional[bytes] = None,
        private_key: Optional[PrivateKeyTypes | bytes] = None,
        public_key: Optional[PublicKeyTypes | bytes] = None,
        password: Optional[bytes] = None,
        encoding: str = "utf-8",
    ) -> None:
        self._path = Path(path)
        self._cipher = cipher
        self._compression = compression
        self._certificate = certificate
        self._private_key = (
            load_private_key(private_key, password=password)
            if isinstance(private_key, bytes)
            else private_key
        )

        self._public_key = (
            load_public_key(public_key) if isinstance(public_key, bytes) else public_key
        )

        self._password = password
        self._encoding = encoding

        self._closed = False

        self._header: Optional[ZXTXHeader] = None
        self._body: Optional[ZXTXBody] = None
        self._raw_data: bytes
        self._data: bytes = b""

        if self._path.exists() and not self._path.is_file():
            raise IsADirectoryError(f"Expected a file path, got '{self._path}'")

        if self._path.exists() and self._path.stat().st_size != 0:
            self._read()

    def _read(self) -> None:
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")

        with _open(self._path, "rb") as f:
            self._raw_data = f.read()

        self._header, self._body = parse_zxtx_header(
            self._raw_data,
            private_key=self._private_key,
            compression_method=(
                self._compression
                if self._compression != COMPRESSION_METHOD.NONE
                else None
            ),
            cipher_method=self._cipher if self._cipher != CIPHER_METHOD.NONE else None,
        )

        self._data = read_zxtx_file(self._header, self._body, self._private_key)

    def _write_current(self) -> None:
        if self._closed:
            raise RuntimeError("Cannot write to a closed file")

        zxtx_bytes = write_zxtx_file(
            data=self._data,
            cipher_method=self._cipher,
            compression_method=self._compression,
            certificate=self._certificate,
            private_key=self._private_key,
            public_key=self._public_key,
        )

        with _open(self._path, "wb") as file:
            file.write(zxtx_bytes)

        self._read()

    def write_stream(self, source: BinaryIO, *, chunk_size: int = 64 * 1024) -> None:
        """Write a stream of bytes to a zxtx file."""
        if self._closed:
            raise RuntimeError("Cannot write to a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        buffer = bytearray()
        while True:
            chunk = source.read(chunk_size)
            if not chunk:
                break
            buffer.extend(chunk)

        self.write_bytes(bytes(buffer))

    def iter_bytes(self, *, chunk_size: int = 64 * 1024) -> Iterator[bytes]:
        """Iterate decoded file bytes in chunks."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        data = self.read_bytes()
        for offset in range(0, len(data), chunk_size):
            yield data[offset : offset + chunk_size]

    def read_stream(self, sink: BinaryIO, *, chunk_size: int = 64 * 1024) -> None:
        """Write decoded file bytes to a sink stream in chunks."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        for chunk in self.iter_bytes(chunk_size=chunk_size):
            sink.write(chunk)

    async def awrite_stream(self, source: Any, *, chunk_size: int = 64 * 1024) -> None:
        """Asynchronously consume bytes from a stream-like source and write a ZXTX file."""
        if self._closed:
            raise RuntimeError("Cannot write to a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        buffer = bytearray()

        if hasattr(source, "__aiter__"):
            async for chunk in source:
                if chunk:
                    buffer.extend(chunk)
        else:
            while True:
                chunk = source.read(chunk_size)
                if inspect.isawaitable(chunk):
                    chunk = await chunk
                if not chunk:
                    break
                buffer.extend(chunk)

        await asyncio.to_thread(self.write_bytes, bytes(buffer))

    async def aiter_bytes(self, *, chunk_size: int = 64 * 1024) -> AsyncIterator[bytes]:
        """Asynchronously iterate decoded file bytes in chunks."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        data = await asyncio.to_thread(self.read_bytes)
        for offset in range(0, len(data), chunk_size):
            yield data[offset : offset + chunk_size]

    async def aread_stream(self, sink: Any, *, chunk_size: int = 64 * 1024) -> None:
        """Asynchronously write decoded bytes to a sink stream in chunks."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")

        async for chunk in self.aiter_bytes(chunk_size=chunk_size):
            written = sink.write(chunk)
            if inspect.isawaitable(written):
                await written

    def write(self, text: str) -> None:
        """Write text to a zxtx file."""
        self._data = text.encode(self._encoding)
        self._write_current()

    def write_bytes(self, data: bytes) -> None:
        """Write bytes to a zxtx file."""
        self._data = data
        self._write_current()

    def append(self, text: str) -> None:
        """Append text to a zxtx file."""
        self._data += text.encode(self._encoding)
        self._write_current()

    def append_bytes(self, data: bytes) -> None:
        """Append bytes to a zxtx file."""
        self._data += data
        self._write_current()

    def read(self) -> str:
        """Read contents of a zxtx file."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if self._data == b"":
            self._read()
        return self._data.decode(self._encoding)

    def read_bytes(self) -> bytes:
        """Read bytes of a zxtx file."""
        if self._closed:
            raise RuntimeError("Cannot read from a closed file")
        if self._data == b"":
            self._read()
        return self._data

    def get_header(self) -> ZXTXHeader:
        """Get header of a zxtx file."""
        if self._header is None:
            if not self._path.exists() or self._path.stat().st_size == 0:
                raise ValueError("Cannot get header from an empty ZXTX file")

            self._read()

        assert self._header is not None
        return self._header

    def close(self) -> None:
        """Close a zxtx file."""
        self._closed = True

    def __enter__(self) -> Self:  # type: ignore
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

        if exc_value:
            (
                exc_value.add_note(
                    f"Uncaught exception while handling '{self._path}', additional information [{self._cipher=}, {self._compression=}]"
                )
                if sys.version_info >= (3, 11)
                else ...
            )

            raise exc_value


def open(
    path: Path | str,
    *,
    cipher: CIPHER_METHOD = CIPHER_METHOD.NONE,
    compression: COMPRESSION_METHOD = COMPRESSION_METHOD.NONE,
    certificate: Optional[bytes] = None,
    private_key: Optional[PrivateKeyTypes | bytes] = None,
    public_key: Optional[PublicKeyTypes | bytes] = None,
    password: Optional[bytes] = None,
    encoding: str = "utf-8",
) -> ZXTXFileHandle:
    """
    Opens a ZXTX file with optional decryption, verification, and decompression.
    """

    return ZXTXFileHandle(
        path=path,
        cipher=cipher,
        compression=compression,
        certificate=certificate,
        private_key=private_key,
        public_key=public_key,
        password=password,
        encoding=encoding,
    )
