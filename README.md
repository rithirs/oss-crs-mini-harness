# oss-crs-mini-harness

A minimal, self-contained Python + C proof-of-concept harness inspired by OpenSSF OSS-CRS. It models an automated vulnerability discovery and patch verification loop for a narrow C parsing domain: **HTTP header & `Content-Length` parsing**.

## Scope & Bug Class
The target C parser (`target/mini_http_parser.c`) processes HTTP request lines, headers, and `Content-Length` values from `stdin` (or a file path argument) and allocates a small body buffer. It models two classic memory-safety defects in size-driven C parsers:
1. **Unbounded length copy into a fixed-size stack buffer** when copying header values.
2. **Integer wraparound on `Content-Length` arithmetic** when computing buffer allocation size (`content_length + 1` or header/body totals).

## Evaluation Loop
1. **Discovery (`crs/finder.py`)**: Runs lightweight C pattern checks to focus test generation on length/size fields, mutates HTTP headers at boundary lengths (including negative `Content-Length` values), executes an AddressSanitizer (ASan) build, and stores one reproducer per unique stack-trace signature under `artifacts/crashes/`.
2. **Patch Verification (`crs/patch_verifier.py`)**: Compiles the baseline and candidate C files (normal + ASan builds), executes functional HTTP regression cases, and replays the same saved crash inputs against both. It emits a JSON scorecard comparing functional pass rates, crash mitigation, and compiler warnings.

## Running Locally
Requires `gcc` (with ASan support), `python3`, and `pytest`:

```bash
make -C target
python3 -m pytest -v
python3 -m crs.patch_verifier --target target/mini_http_parser.c
python3 -m crs.patch_verifier --target patches/fixed_http_parser.c
```

## Running via Docker
```bash
docker build -t oss-crs-mini-harness .
docker run --rm oss-crs-mini-harness
```

---
