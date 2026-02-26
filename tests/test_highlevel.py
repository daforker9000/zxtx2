import asyncio
import datetime
import io
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from zxtx import open as zxtx_open
from zxtx.constants import CIPHER_METHOD, COMPRESSION_METHOD
from zxtx.signer import load_private_key, load_public_key

_py310 = sys.version_info.major == 3 and sys.version_info.minor == 10


class AsyncBytesSource:
    def __init__(self, payload: bytes, chunk_size: int):
        self._payload = payload
        self._chunk_size = chunk_size
        self._offset = 0

    async def read(self, n: int) -> bytes:
        del n
        if self._offset >= len(self._payload):
            return b""

        next_offset = min(self._offset + self._chunk_size, len(self._payload))
        chunk = self._payload[self._offset : next_offset]
        self._offset = next_offset
        await asyncio.sleep(0)
        return chunk


class AsyncBytesSink:
    def __init__(self):
        self._chunks = []

    async def write(self, chunk: bytes) -> int:
        self._chunks.append(chunk)
        await asyncio.sleep(0)
        return len(chunk)

    def getvalue(self) -> bytes:
        return b"".join(self._chunks)


@pytest.fixture
def temp_dir():
    with TemporaryDirectory() as tmp_dir:
        yield Path(tmp_dir)


@pytest.fixture
def rsa_keys(tmp_path):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=1024,
    )
    public_key = private_key.public_key()

    # Verify public key matches private key
    expected_pub_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    actual_pub_bytes = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert actual_pub_bytes == expected_pub_bytes, "Public key mismatch"

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZXTX"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ZXTX Signing Key"),
        ]
    )

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.datetime.now(datetime.UTC if not _py310 else datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime.now(datetime.UTC if not _py310 else datetime.timezone.utc)
            + datetime.timedelta(days=3650)
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    # Write keys and certificate to files
    priv_path = tmp_path / "private_key.pem"
    pub_path = tmp_path / "public_key.pem"
    cert_path = tmp_path / "certificate.pem"

    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    return priv_path, pub_path, cert_path


@pytest.mark.parametrize(
    "cipher, compression",
    [
        (CIPHER_METHOD.NONE, COMPRESSION_METHOD.NONE),
        (CIPHER_METHOD.AES256_GCM, COMPRESSION_METHOD.NONE),
        (CIPHER_METHOD.CHACHA20_POLY1305, COMPRESSION_METHOD.NONE),
        # (CIPHER_METHOD.AES256_CTR_HMAC, COMPRESSION_METHOD.NONE),
        # FIXME: results in error. why? no fucking idea.
        (CIPHER_METHOD.NONE, COMPRESSION_METHOD.ZLIB),
    ],
)
def test_write_read_roundtrip(temp_dir, rsa_keys, cipher, compression):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "test.zxtx"
    text_data = "Hello, ZXTX!"

    zfile = zxtx_open(
        path=file_path,
        cipher=cipher,
        compression=compression,
        private_key=priv_key,
        public_key=pub_key,
        certificate=cert_bytes,
        password=None,
    )

    # Write and read text
    zfile.write(text_data)
    assert zfile.read() == text_data

    # Append and read text
    zfile.append(" More data.")
    assert zfile.read() == text_data + " More data."

    # Write and read bytes
    binary_data = b"\x00\x01\x02\x03\x04"
    zfile.write_bytes(binary_data)
    assert zfile.read_bytes() == binary_data

    # Append and read bytes
    zfile.append_bytes(b"\x05\x06")
    assert zfile.read_bytes() == binary_data + b"\x05\x06"

    zfile.close()


def test_context_manager_usage(temp_dir, rsa_keys):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "context.zxtx"
    text_data = "Context manager test"

    with zxtx_open(
        file_path,
        cipher=CIPHER_METHOD.NONE,
        compression=COMPRESSION_METHOD.NONE,
        private_key=priv_key,
        public_key=pub_key,
        certificate=cert_bytes,
        password=None,
    ) as zfile:
        zfile.write(text_data)
        assert zfile.read() == text_data

    # After close, writing or reading should raise
    with pytest.raises(RuntimeError):
        zfile.write("Should fail after close")

    with pytest.raises(RuntimeError):
        zfile.read()


def test_error_on_closed_file(temp_dir, rsa_keys):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "closed.zxtx"
    zfile = zxtx_open(
        file_path,
        private_key=priv_key,
        public_key=pub_key,
        certificate=cert_bytes,
        password=None,
    )
    zfile.close()

    with pytest.raises(RuntimeError):
        zfile.write("Should fail")

    with pytest.raises(RuntimeError):
        zfile.append("Should fail")

    with pytest.raises(RuntimeError):
        zfile.read_bytes()


def test_get_header(temp_dir, rsa_keys):
    priv_path, pub_path, _ = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())

    file_path = temp_dir / "header.zxtx"
    data = "Header test data"

    zfile = zxtx_open(file_path, private_key=priv_key, public_key=pub_key)
    zfile.write(data)
    header = zfile.get_header()

    assert header.original_size == len(data.encode(zfile._encoding))


def test_load_keys_from_bytes(temp_dir, rsa_keys):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "key_bytes.zxtx"
    text_data = "Key bytes test"

    priv_bytes = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    pub_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    zfile = zxtx_open(
        file_path,
        private_key=priv_bytes,
        public_key=pub_bytes,
        certificate=cert_bytes,
        password=None,
    )

    zfile.write(text_data)
    assert zfile.read() == text_data


def test_get_header_on_empty_file_raises_clear_error(temp_dir):
    file_path = temp_dir / "empty.zxtx"
    zfile = zxtx_open(file_path)

    with pytest.raises(ValueError, match="Cannot get header from an empty ZXTX file"):
        zfile.get_header()


def test_stream_write_read_and_iter_bytes(temp_dir, rsa_keys):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "stream.zxtx"
    payload = (b"chunked-data-" * 4096) + b"end"

    zfile = zxtx_open(
        file_path,
        private_key=priv_key,
        public_key=pub_key,
        certificate=cert_bytes,
    )

    zfile.write_stream(io.BytesIO(payload), chunk_size=1024)

    sink = io.BytesIO()
    zfile.read_stream(sink, chunk_size=513)
    assert sink.getvalue() == payload

    rebuilt = b"".join(zfile.iter_bytes(chunk_size=700))
    assert rebuilt == payload


def test_stream_methods_validate_chunk_size(temp_dir):
    zfile = zxtx_open(temp_dir / "chunk-size.zxtx")

    with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
        zfile.write_stream(io.BytesIO(b"abc"), chunk_size=0)

    zfile.write_bytes(b"abc")

    with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
        list(zfile.iter_bytes(chunk_size=0))

    with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
        zfile.read_stream(io.BytesIO(), chunk_size=0)


def test_stream_methods_on_closed_file_raise(temp_dir):
    zfile = zxtx_open(temp_dir / "closed-stream.zxtx")
    zfile.write_bytes(b"abc")
    zfile.close()

    with pytest.raises(RuntimeError, match="Cannot write to a closed file"):
        zfile.write_stream(io.BytesIO(b"new"))

    with pytest.raises(RuntimeError, match="Cannot read from a closed file"):
        list(zfile.iter_bytes())

    with pytest.raises(RuntimeError, match="Cannot read from a closed file"):
        zfile.read_stream(io.BytesIO())


def test_async_stream_write_read_and_iter_bytes(temp_dir, rsa_keys):
    priv_path, pub_path, cert_path = rsa_keys
    priv_key = load_private_key(priv_path.read_bytes())
    pub_key = load_public_key(pub_path.read_bytes())
    cert_bytes = cert_path.read_bytes()

    file_path = temp_dir / "async-stream.zxtx"
    payload = (b"async-chunk-" * 2048) + b"done"

    zfile = zxtx_open(
        file_path,
        private_key=priv_key,
        public_key=pub_key,
        certificate=cert_bytes,
    )

    async def run_async_roundtrip() -> bytes:
        await zfile.awrite_stream(
            AsyncBytesSource(payload, chunk_size=777), chunk_size=1024
        )

        sink = AsyncBytesSink()
        await zfile.aread_stream(sink, chunk_size=513)

        rebuilt = bytearray()
        async for chunk in zfile.aiter_bytes(chunk_size=401):
            rebuilt.extend(chunk)

        assert sink.getvalue() == payload
        return bytes(rebuilt)

    assert asyncio.run(run_async_roundtrip()) == payload


def test_async_stream_methods_validate_chunk_size(temp_dir):
    zfile = zxtx_open(temp_dir / "async-chunk-size.zxtx")

    async def run_chunk_checks() -> None:
        with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
            await zfile.awrite_stream(
                AsyncBytesSource(b"abc", chunk_size=1), chunk_size=0
            )

        zfile.write_bytes(b"abc")

        with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
            async for _ in zfile.aiter_bytes(chunk_size=0):
                pass

        with pytest.raises(ValueError, match="chunk_size must be greater than 0"):
            await zfile.aread_stream(AsyncBytesSink(), chunk_size=0)

    asyncio.run(run_chunk_checks())


def test_async_stream_methods_on_closed_file_raise(temp_dir):
    zfile = zxtx_open(temp_dir / "async-closed-stream.zxtx")
    zfile.write_bytes(b"abc")
    zfile.close()

    async def run_closed_checks() -> None:
        with pytest.raises(RuntimeError, match="Cannot write to a closed file"):
            await zfile.awrite_stream(AsyncBytesSource(b"new", chunk_size=2))

        with pytest.raises(RuntimeError, match="Cannot read from a closed file"):
            async for _ in zfile.aiter_bytes():
                pass

        with pytest.raises(RuntimeError, match="Cannot read from a closed file"):
            await zfile.aread_stream(AsyncBytesSink())

    asyncio.run(run_closed_checks())
