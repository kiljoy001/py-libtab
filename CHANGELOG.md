# Changelog

All notable changes to py-libtab are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-08-11

Completes the row-index work started in 0.3.0. Growing the buckets fixed the
bucket chains; two linear scans over `t->rows[]` remained, so a full-table
write was still quadratic.

### Fixed
- `tab_add_row` no longer rescans every row after a deduplicated insert.
  `already_present()` had just matched the row in its bucket chain and
  discarded it. Any writer that shares a head value across rows hit this on
  every row after the first. Measured on the C side, writing a table with two
  cell mutations per row: 40,000 records 4.29s to 0.16s, 80,000 19.50s to
  0.33s, 160,000 **82.96s to 0.64s**, and linear to 320,000.
- `tab_rowmap_rehash` gained a form taking the `TabRow` the caller already
  holds, instead of re-deriving it from the chain by walking every row. Kept
  for correctness rather than measured gain: instrumenting the counter shows
  that path fires once across a suite issuing 240,000 `tab_set` calls, because
  `tab_set` only rehashes when a mutation changes the row's canonical hash.

### Added
- Regression tests for both, in the C suite. `test_set_scaling` asserts that
  doubling the rows costs under 3x the time with cell mutation; quadratic
  gives ~4x. `test_dedup_after_growth` re-adds every row in reverse and
  asserts nothing is inserted — one duplicate means `tab_commit` writes two
  rows for one logical record and `tab_open` reads them back as distinct.

  Both needed care to detect anything, found by mutation testing. The scaling
  test passed with the fix reverted until the head values were made to collide,
  because unique keys never reach the dedup path. The dedup test passed until
  the re-add was reversed, because ascending order revisits a stranded key
  while its bucket is still the one it was stranded from.

## [0.3.0] - 2026-08-11

The C sources now come from [kiljoy001/libtab](https://github.com/kiljoy001/libtab),
which is the single place the Go, Python and 9lx copies are maintained. Three
copies had drifted apart, each holding fixes the others lacked; this vendors
their union.

### Fixed
- Hash buckets grow with the table. A table built by `tab_create` previously
  kept its initial 16 buckets however many rows arrived, so every bucket walk
  degraded into a full scan with an allocation per step. Measured on the C
  side: 20,000 rows went from 4.52s to 0.02s, and 160,000 rows from 126.71s.
- Error messages name the column or value they are about. Plan 9's `%q` is not
  a built-in fmt verb, so without an explicit `fmtinstall` all 26 messages
  using it printed the verb literally — `column %q% not in schema`.
- A column rejected during schema parsing no longer leaks its strings.

### Changed
- `test_native_malformed_schema` asserts `TabulaError` rather than a bare
  `Exception`, which also passed when the test itself raised `AttributeError`.
- `examples/Pipfile.lock` is no longer tracked. A lockfile pins an
  application's resolved dependency tree; this is a library, and the Pipfile
  depends on libtab itself.

## [0.2.0] - 2026-07-27

### Added
- `keypair()` — generate an Ed25519 signing keypair in one call, seeded from
  the OS CSPRNG (`secrets.token_bytes`). Signing no longer requires
  hand-rolling `ctypes` buffers.
- A clearer error when opening a `.tab` file fails because a value contains an
  unquoted space: the message now names the real cause (ndb values with spaces
  must be double-quoted, e.g. `payee="Widget LLC"`) instead of a bare
  "undeclared column".
- `examples/demo_tamper_evident.py` — a short, runnable walkthrough: a signed
  payment amount is forged on disk and the signature check catches it.

### Changed
- **Public API renamed to the Tabula vocabulary.** A `.tab` file is a Tabula:
  - `NativeTable` → `Tabula`
  - `NativeColumn` → `Column`
  - `NativeRow` → `Row`
  - `LibtabNativeError` → `TabulaError`
  - `NativeUnavailable` → `TabulaUnavailable`

  The old names still work but are deprecated (see below). The internal
  `libtab.native` module keeps its name.
- Package description and README lead with what libtab is — a lightweight,
  greppable document store with a declared schema and optional per-field
  encryption — rather than implementation details.
- PyPI metadata now states Linux x86_64 support explicitly (trove
  classifiers); a source build on other platforms fails with a clear message
  instead of a cryptic compiler error.

### Deprecated
- The `Native*` names (`NativeTable`, `NativeColumn`, `NativeRow`,
  `NativeError`, `NativeUnavailable`) remain importable as aliases for the new
  Tabula names, so existing code keeps working. They will be removed in a
  future release; migrate to the new names.

## [0.1.0] - 2026-07-26

### Added
- Initial release: a ctypes binding to objective-9c's `libtab` C
  implementation for reading and writing `.tab` files.
- Typed columns: plain, `HASHED` (BLAKE2b / argon2id), and `SIGNED` (Ed25519),
  with `verify_hash` / `verify_signed`.
- `seal()` / `unseal()` and `set_sealed()` / `get_sealed()` for per-field
  confidentiality (XChaCha20-Poly1305).
- Prebuilt manylinux x86_64 wheels (CPython 3.10–3.13) — `pip install libtab`
  needs no compiler.

[0.2.0]: https://github.com/kiljoy001/py-libtab/releases/tag/v0.2.0
[0.1.0]: https://github.com/kiljoy001/py-libtab/releases/tag/v0.1.0
