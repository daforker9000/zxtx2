Newcomer Guide
==============

What this project is
--------------------

**ZXTX** is a Python library and CLI for a binary container format that combines:

- metadata + integrity checks,
- optional compression,
- optional encryption,
- optional signing.

The core flow is: **input bytes -> (compress) -> (encrypt) -> package as ZXTX bytes** on write,
and the reverse on read.

Repository map
--------------

- ``src/zxtx``: runtime library and CLI implementation.
- ``tests``: end-to-end and algorithm-matrix tests.
- ``docs/source``: Sphinx docs.
- ``SPECIFICATION.md``: byte-level wire format.
- ``examples``: small scripts for local experimentation.

Core runtime modules
--------------------

- ``highlevel.py``: user-facing ``open()`` API and ``ZXTXFileHandle`` class.
- ``writer.py``: builds headers/body and serializes final ``.zxtx`` bytes.
- ``parser.py``: parses header/body and validates checksum/hash before returning payload.
- ``encryption.py`` / ``decryption.py``: AEAD and CTR+HMAC primitives + RSA key wrapping.
- ``signer.py`` / ``verifier.py``: key loading + cert-backed signature helper routines.
- ``cli.py``: command line UX (``write``, ``read``, ``dump``).

Execution model (high-level)
----------------------------

1. Caller writes bytes through ``ZXTXFileHandle``.
2. ``writer.write_zxtx_file`` constructs metadata (sizes, timestamp, digest, checksums).
3. Data is optionally compressed.
4. Data is optionally encrypted; when encrypted, a per-file session key is wrapped with RSA.
5. Header fields are signed (if key/certificate provided).
6. On read, parser validates structure + CRC/hash, decrypts/decompresses, then returns bytes.

What is already validated vs. not (today)
-----------------------------------------

- **Validated on read by default:** magic number, CRC32 of payload section, and SHA-256 of
  decompressed plaintext.
- **Not automatically validated on read:** embedded signature/certificate.
  Signature verification exists in ``zxtx.verifier``, but the parser/high-level read path does
  not currently call it.

This is useful context if you are debugging authenticity requirements: tamper detection for
payload integrity exists, but certificate-backed signature verification is currently a separate,
explicit step.

Where to start as a new contributor
-----------------------------------

1. Read ``SPECIFICATION.md`` to understand header layout and offsets.
2. Read ``highlevel.py`` to learn public API behavior.
3. Trace ``writer.py`` + ``parser.py`` together (they are inverse operations).
4. Run tests in ``tests/test_highlevel.py`` and ``tests/test_rsa.py`` to see integration behavior.
5. Use ``examples/`` scripts to generate quick local samples.

Recommended next tasks for learning
-----------------------------------

- Add an integration test that exercises signature verification through an explicit helper call
  after parsing.
- Reconcile docs/examples that mention ``ZSTD`` with the actual enum values.
- Add a developer script or ``Makefile`` target that runs tests with ``PYTHONPATH=src`` to avoid
  local import confusion.

Common gotchas
--------------

- Cipher/compression values are enum-backed integers in the CLI.
- Some docs and examples may refer to values that do not currently exist in enums
  (for example, ``ZSTD`` vs ``BROTLI``). Prefer ``src/zxtx/constants.py`` as the source of truth.
- Encrypted files require a private key at read time.
