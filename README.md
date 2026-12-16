# oss-crs-mini-harness

[![Terminal Demo 3](assets/demo3.gif)](https://asciinema.org/a/9MTLeFWIDg1iWpGo)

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

## Verification Output

```text
❯ make -C target

❯ python3 -m pytest -v

==================================== test session starts ====================================
platform darwin -- Python 3.14.7, pytest-9.2.0, pluggy-1.7.0 -- /Library/Frameworks/Python.framework/Versions/3.14/bin/python3
cachedir: .pytest_cache
rootdir: /Users/rrsharon/projects/oss-crs-mini-harness
collected 5 items                                                                           

tests/test_crs_pipeline.py::test_end_to_end_discovery_and_patch_verification PASSED                                                                [ 20%]
tests/test_crs_pipeline.py::test_finder_generates_header_and_content_length_boundaries PASSED                                                      [ 40%]
tests/test_crs_pipeline.py::test_finder_deduplicates_crashes_by_stack_signature PASSED                                                             [ 60%]
tests/test_crs_pipeline.py::test_scorecard_cli_emits_json_comparison PASSED                                                                        [ 80%]
tests/test_crs_pipeline.py::test_verification_report_captures_unique_build_warnings PASSED                                                         [100%]

=================================================================== 5 passed in 6.91s ====================================================================
❯ python3 -m crs.patch_verifier --target target/mini_http_parser.c

{
  "build_status": {
    "baseline_compiled": true,
    "patched_compiled": true
  },
  "build_warnings": {
    "baseline": {
      "count": 0,
      "messages": []
    },
    "delta": 0,
    "patched": {
      "count": 0,
      "messages": []
    }
  },
  "crash_mitigation_rate": {
    "baseline_crashes": 1,
    "patched_crashes": 1,
    "rate": 0.0
  },
  "functional_pass_rate": {
    "baseline": {
      "passed": 4,
      "rate": 1.0,
      "total": 4
    },
    "patched": {
      "passed": 4,
      "rate": 1.0,
      "total": 4
    }
  },
  "targets": {
    "baseline": "/Users/rrsharon/projects/oss-crs-mini-harness/target/mini_http_parser.c",
    "patched": "/Users/rrsharon/projects/oss-crs-mini-harness/target/mini_http_parser.c"
  }
}
❯ python3 -m crs.patch_verifier --target patches/fixed_http_parser.c

{
  "build_status": {
    "baseline_compiled": true,
    "patched_compiled": true
  },
  "build_warnings": {
    "baseline": {
      "count": 0,
      "messages": []
    },
    "delta": 0,
    "patched": {
      "count": 0,
      "messages": []
    }
  },
  "crash_mitigation_rate": {
    "baseline_crashes": 1,
    "patched_crashes": 0,
    "rate": 1.0
  },
  "functional_pass_rate": {
    "baseline": {
      "passed": 4,
      "rate": 1.0,
      "total": 4
    },
    "patched": {
      "passed": 4,
      "rate": 1.0,
      "total": 4
    }
  },
  "targets": {
    "baseline": "/Users/rrsharon/projects/oss-crs-mini-harness/target/mini_http_parser.c",
    "patched": "/Users/rrsharon/projects/oss-crs-mini-harness/patches/fixed_http_parser.c"
  }
}
```

---

Disclosure: Partly vibe-coded using Gemini.