# oss-crs-mini-harness

A minimal, self-contained Python + C proof-of-concept harness inspired by OpenSSF OSS-CRS. It models an automated vulnerability discovery and patch verification loop for a narrow C parsing domain: **HTTP header & `Content-Length` parsing**.

## Scope & Bug Class
The target C parser (`target/mini_http_parser.c`) processes HTTP request lines, headers, and `Content-Length` values from `stdin` (or a file path argument) and allocates a small body buffer. It models two classic memory-safety defects in size-driven C parsers:
1. **Unbounded length copy into a fixed-size stack buffer** when copying header values.
2. **Integer wraparound on `Content-Length` arithmetic** when computing buffer allocation size (`content_length + 1` or header/body totals).

## Evaluation Loop
1. **Discovery (`crs/finder.py`)**: Runs lightweight C pattern checks to focus test generation on length/size fields, generates boundary and oversized inputs, executes an AddressSanitizer (ASan) build, and stores crash inputs under `artifacts/crashes/`.
2. **Patch Verification (`crs/patch_verifier.py`)**: Compiles a candidate C file (normal + ASan builds), executes functional HTTP regression cases to confirm valid traffic still succeeds, and replays saved crash inputs under ASan to verify crashes are resolved.

## Running Locally
Requires `gcc` (with ASan support), `python3`, and `pytest`:

```bash
make -C target
pytest -v
python3 -m crs.patch_verifier --target target/mini_http_parser.c
python3 -m crs.patch_verifier --target patches/fixed_http_parser.c
```

## Running via Docker
```bash
docker build -t oss-crs-mini-harness .
docker run --rm oss-crs-mini-harness
```

---

### `Dockerfile`

```dockerfile
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    python3 \
    python3-pytest \
    libasan8 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . /workspace

RUN make -C /workspace/target clean && make -C /workspace/target

CMD ["pytest", "-v"]