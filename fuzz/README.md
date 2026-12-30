# Fuzzing

This directory contains the `cargo-fuzz` targets for untrusted parser inputs in
`downpour`. The fuzz crate is not part of the library build and is not required
to pass the normal test suite.

## Targets

- `content_range`: HTTP `Content-Range` parser
- `retry_after`: HTTP `Retry-After` parser
- `checksums_b3`: single-digest `CHECKSUMS.b3` parser
- `journal`: in-memory journal frame parser
- `resume_record`: resume header and segment checkpoint decoder
- `http_metadata`: ETag, HTTP date, Content-Range, and response header validation

Each target caps its input before calling the parser adapter. The adapters are
compiled only with the non-default `fuzzing` feature and are hidden from
rendered documentation.

## Seeds

Committed seeds live under `testdata/fuzz_seeds/<target>/` so they remain part
of the root package instead of the nested fuzz package. They cover valid inputs,
boundary values, malformed syntax, and damaged journal frames. The stable test
module in `src/parse/fuzz_tests.rs` loads the same files, runs every truncated
prefix and single-bit mutation, and adds deterministic pseudo-random inputs.
A normal `cargo test` therefore runs the parser seeds without nightly or
`cargo-fuzz`.

## Running libFuzzer

The targets can be compile-checked with stable Cargo without installing
`cargo-fuzz`:

```sh
cargo check --manifest-path fuzz/Cargo.toml --all-targets --locked
```

When `cargo-fuzz` and a nightly toolchain are available, copy the committed
seed directories into the ignored `fuzz/corpus/` working directory before
fuzzing:

```sh
mkdir -p fuzz/corpus
cp -r testdata/fuzz_seeds/. fuzz/corpus/
```

On Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force fuzz\corpus
Copy-Item -Recurse testdata\fuzz_seeds\* fuzz\corpus\
```

Then run the targets from the repository root:

```sh
cargo fuzz run content_range fuzz/corpus/content_range
cargo fuzz run retry_after fuzz/corpus/retry_after
cargo fuzz run checksums_b3 fuzz/corpus/checksums_b3
cargo fuzz run journal fuzz/corpus/journal
cargo fuzz run resume_record fuzz/corpus/resume_record
cargo fuzz run http_metadata fuzz/corpus/http_metadata
```

For a crash, timeout, or panic, minimize the reproducer with `cargo fuzz tmin`,
copy the minimized input into the matching `testdata/fuzz_seeds/<target>/`
directory, and add a stable regression assertion in `src/parse/fuzz_tests.rs`.
Do not commit generated corpus or artifact directories.
