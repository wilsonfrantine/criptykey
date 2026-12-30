# CriptyKey v2 — Phase 7 Security & Quality Review

**Status:** Internal review completed — **NOT** an independent security audit  
**Date:** 2026-12-30  
**Scope:** `criptykey-core`, `criptykey-app`, `criptykey-manifest`, `criptykey-desktop`, `Cargo.lock`, `.github/workflows/ci.yml`

> **Important:** This document records an internal, repository-level engineering and security review. It does **not** substitute for an independent cryptographic/security audit, online advisory database scanning (`cargo audit` / `cargo deny`), or native validation on Windows/macOS/Wayland desktops.

## 1. Cryptographic Implementation Review

Reviewed all modules in `crates/criptykey-core/src/`:

- **Argon2id v1.3 (`kdf.rs`):** Matches `CRYPTO-SPEC.md` (`m = 65,536 KiB`, `t = 3`, `p = 1`, `32`-byte output). Credential derivation uses the fixed 16-byte ASCII salt `CriptyKey-v1-KDF` and runs once per unlocked session (`session.rs`).
- **HKDF-SHA-256 (`kdf.rs`, `cred.rs`, `manifest_crypto.rs`):** Verified against RFC 5869 vector 1. Credential Extract salt is `CriptyKey-Credential-v1`; Expand label is `CriptyKey/v2/credential-context-key` with canonical TLV (`0x0001..=0x0005`). Manifest Extract salt is `CriptyKey/v2/manifest-extract`; Expand info is `CriptyKey/v2/manifest-encryption-key || u16_be(len) || ASCII(manifest_protocol_id)`.
- **Candidate stream & rejection sampling (`stream.rs`, `template.rs`):** HMAC-SHA-256 with `CriptyKey/v2/candidate-stream || u64_be(candidate_index) || u32_be(block_index)`, failing closed on `u32` block counter overflow and after `65,536` candidate attempts. Exhaustive verification across all `byte` (`0..=255`) and `alphabet_len` (`0..=300`) confirms exact uniform bucket counts (`floor(256 / n) * n` cutoff, zero modulo bias).
- **Manifest AEAD (`manifest_crypto.rs`):** Fresh OS-CSPRNG (`getrandom`) 16-byte salt and 24-byte nonce per encryption. Canonical AAD covers fields 1–10 and field 12 (explicitly excluding the 24-byte nonce, passed separately to XChaCha20-Poly1305). All header, identifier, KDF-profile, and length bounds (`<= 4 MiB`) execute strictly **before** Argon2id or plaintext allocation. Derived manifest keys never leave `criptykey-core`.
- **Canonicalization & identifiers (`canonical.rs`, `protocol.rs`):** Exact case-sensitive ASCII matching with no fallback. `service_id` uses UTS #46 Non-Transitional (`UseSTD3ASCIIRules`, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `VerifyDnsLength`).
- **Test vectors:** Existing reference vectors in `specs/test-vectors/` (`ck-cred-v1.json`, `ck-manifest-v1.json`, `ck-manifest-schema-v1.json`) pass. Additional cross-implementation interoperability vectors remain pending before removing `draft` status.

## 2. Memory Handling & `unsafe` Audit

- **Hardened in Phase 7 (`canonical.rs`):** `canonicalize_passphrase` previously allocated `String::with_capacity(text.len())` and called `normalized.extend(text.nfc())`. Inputs containing NFC-expanding code points (e.g., `U+0F73`, 3 bytes → 6 bytes) could trigger a heap reallocation freeing an unzeroized temporary buffer. Fixed by pre-allocating `MAX_PASSPHRASE_BYTES` (1,024 bytes) and appending char-by-char with an upfront byte-bound check, eliminating reallocation.
- **Hardened in Phase 7 (`criptykey-desktop/src/clipboard.rs`):** Added a defensive `bytes.is_empty()` guard before `GlobalAlloc(GMEM_MOVEABLE, ...)` in the Windows backend and replaced `ptr::write_bytes` on the failed-transfer cleanup path with `.zeroize()` to better resist dead-store elimination before `GlobalFree`.
- **Secret wrappers:** `GeneratedCredential` and `CredentialSession` derive `Zeroize` + `ZeroizeOnDrop`, redact `Debug`, and avoid `Display`/`Clone`. `CandidateStream` zeroizes HMAC tags immediately after copying and derives `Zeroize` + `ZeroizeOnDrop`.
- **UI cleanup (`criptykey-desktop/src/ui.rs`):** All passphrase reads pass through `take_ui_passphrase` (immediately clearing the Slint property) and `take_passphrase_buffer` / `clear_sensitive_string` (`zeroize`). Generated credentials are cleared on explicit clear, `lock()`, expiration, and after the synchronized 30-second countdown.
- **Logging:** Workspace scan confirmed **zero** `println!`, `eprintln!`, `print!`, `eprint!`, `dbg!`, `log::`, or `tracing::` calls in production code (only `examples/bench_argon2id.rs`).
- **`unsafe` confinement:**
  - `criptykey-core`: `#![forbid(unsafe_code)]`
  - `criptykey-app`: `#![forbid(unsafe_code)]`
  - `criptykey-manifest`: `#![forbid(unsafe_code)]`
  - `criptykey-desktop`: `#![deny(unsafe_code)]`; all `unsafe` blocks are strictly confined to `#[cfg(windows)] mod win32` inside `crates/criptykey-desktop/src/clipboard.rs`.

## 3. Dependency Audit (Offline Snapshot)

| Crate | Normal transitive packages | Registry source |
|---|---:|---|
| `criptykey-core` | 83 | 100% `crates.io` |
| `criptykey-app` | 84 | 100% `crates.io` |
| `criptykey-manifest` | 85 | 100% `crates.io` |
| `criptykey-desktop` | 475 | 100% `crates.io` |

- `Cargo.lock` contains **zero** git, path, or third-party registry sources outside `crates.io`.
- Core crypto stack (`argon2 0.5.3`, `chacha20poly1305 0.10.1`, `hkdf 0.12.4`, `hmac 0.12.1`, `sha2 0.10.9`, `getrandom 0.2.17`, `zeroize 1.9.2`) has clean single-version resolution in `criptykey-core`.
- Pinned Unicode/IDNA data matches `D-028` (`idna 1.1.0`, `idna_adapter 1.2.2`, `icu_normalizer` / `icu_properties` `2.4.0`, `unicode-normalization 0.1.26`).
- `criptykey-desktop` expands the dependency graph ~5.6× (475 packages) due to `slint 1.19.1`, `winit 0.30.13`, `resvg`/`usvg`, and `accesskit` (with duplicate `tiny-skia` `0.11.4`/`0.12.0` and `calloop` `0.13.0`/`0.14.5` pulled transitively by Slint/winit).
- **Note:** `cargo-audit` / `cargo-deny` advisory databases were **not** available in the offline review environment. A `rustsec/audit-check@v2` job has been added in `.github/workflows/ci.yml` to run online in CI.

## 4. Malformed Input & Adversarial / Fuzz-Style Testing

Added deterministic, seeded PRNG fuzz-style suites (zero new dependencies, run inside `cargo test --workspace --offline --locked`):

- `crates/criptykey-core/tests/adversarial_fuzz.rs`
  - `decode_tlv`: 5,000 random inputs, crafted `u32::MAX` lengths, partial headers, 2,000 mutated/truncated/extended valid TLVs + strict re-encoding invariant.
  - `canonicalize_passphrase`, `canonicalize_account`, `canonicalize_service`: 4,000 random raw byte inputs + 4,000 hostile Unicode strings (bidi overrides, ZWJ/ZWNJ, NUL, controls, fullwidth separators, combining marks) + idempotence check + explicit NFC-expansion boundary test (`\u{0F73}` × 170 vs × 171).
  - `decrypt_manifest`: 5,000 random envelopes + exhaustive single-byte flip across every header byte offset verifying pre-KDF rejection with empty passphrase + oversized (`4 MiB + 1`) + invalid/non-ASCII identifier lengths.
  - `rejection_sample_byte`: exhaustive check for `byte` `0..=255` × `alphabet_len` `0..=300`.
  - `validate_template_params` & protocol/template ID parsers: boundary and control-byte rejection tests.
- `crates/criptykey-manifest/tests/adversarial_fuzz.rs`
  - `decode_manifest`: 5,000 random inputs + 200 generated valid manifests (0–12 entries) with 5,000 targeted multi-byte mutations, truncations, and trailing bytes + strict canonical re-encoding invariant.
  - Crafted TLV smuggling tests: `entry_count = u32::MAX`, `entry_len = u32::MAX`, `confirmed_revision = u64::MAX` with pending rotation, non-UTF-8 `account_id`, trailing root dot in `service_id`, `MAX_MANIFEST_ENTRIES + 1`, `MAX_MANIFEST_PLAINTEXT_SIZE + 1`.
  - Storage input hardening: directory path, empty path, oversized file (`4 MiB + 1`), empty file, refusing `save_new_manifest` over an existing directory.

*Coverage-guided continuous fuzzing (`cargo-fuzz` / `libfuzzer-sys`) requires installing nightly + `libfuzzer-sys` online and remains recommended alongside the offline deterministic suite.*

## 5. CI & Release Integrity Review

- Added `.github/workflows/ci.yml` covering `cargo fmt --all -- --check`, `cargo clippy --locked` (headless crates with `-D warnings`), `cargo test --workspace --locked` across `ubuntu-latest` / `windows-latest` / `macos-latest`, and `rustsec/audit-check@v2`.
- Against `docs/RELEASE.md`:
  - **In place:** locked `Cargo.lock`, workspace tests, offline-capable builds, no embedded secrets, MIT license, static redacted errors.
  - **Pending (Phase 8):** signed desktop binaries, artifact checksums, reproducible build verification, SBOM generation, release notes, and published support policy.

## 6. Known Limitations & Unresolved Issues

1. **No independent security/cryptographic audit yet** — `ck-cred-v1` and `ck-manifest-v1` remain `draft`.
2. **Offline advisory audit not executed** — `cargo audit` / `rustsec/audit-check@v2` must run online (configured in CI).
3. **Argon2id Windows benchmark pending** (`D-018`, `D-026`) — only Linux/WSL2 baseline (~108 ms) has been measured; macOS and Android use Linux as an explicit provisional proxy only.
4. **Cross-implementation UTS #46 vectors pending** (`D-028`) — additional external reference vectors required before protocol freeze.
5. **Cross-platform native runtime validation pending:** Windows `windows-sys` clipboard compilation/suppression flags (`D-046`), Windows manifest `hard_link`/`rename`/dir-sync/permissions (`D-042`, note `hard_link` may fail on FAT32/exFAT/some network shares), Linux desktop `rfd` portal dialogs (`D-047`), Wayland multi-MIME `x-kde-passwordManagerHint` (`D-046`), and native screen readers.
6. **Unix clipboard helper risks (`D-046`):** `wl-copy` and `xsel` are resolved via `PATH`, run as external subprocesses (secrets sent on `stdin`, never argv), and `child.wait()` has no timeout if a helper stalls.
7. **Manifest TOCTOU and offline rollback (`D-041`):** Without OS lockfiles, concurrent local writes have a narrow check-then-rename race window; offline restoration of an older valid manifest cannot be detected without an external monotonic anchor. `read_bounded_envelope` follows symlinks to regular files (whereas `save_new_manifest` uses `symlink_metadata`).
8. **Transient clipboard clear failure (`D-048`):** `clear_clipboard()` clears `clipboard_dirty` before calling the backend to avoid `tick()` error loops; a transient failure requires clicking **"Limpar agora"** or overwriting the clipboard manually.
9. **Best-effort memory zeroization:** Rust, allocator internals, OS swap/hibernation, IME caches, and Slint UI text buffers may retain transient secret copies outside application control.
10. **Slint `#[edition = "1.19"]` deprecation warnings:** Two `slint!` macros in `crates/criptykey-desktop/src/ui.rs` emit deprecation warnings under `slint 1.19.1`; intentionally deferred until Slint 1.19 language behavior changes are reviewed.
11. **Native file dialog runtime validation (`D-047`):** `rfd` (`0.18`, `xdg-portal` on Linux, native COM/AppKit on Windows/macOS) is now wired into `SystemFileDialog`, keeping manual path entry as the primary control and graceful `Unavailable` fallback when no D-Bus session bus or `zenity` binary is available on Linux. Native runtime validation across Windows, macOS, and full Linux desktop sessions remains pending.
12. **Fixed protocol salt trade-off (`D-019`):** Required for deterministic Stateless derivation; allows shared precomputation across users against weak master passphrases.
