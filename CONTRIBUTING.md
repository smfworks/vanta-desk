# Contributing to Vanta Desk

Thank you for your interest in contributing to Vanta Desk!

## Clean-Room & Licensing Rules

- Vanta Desk is 100% clean-room MIT-licensed software.
- Do not copy code, schemas, or assets from third-party computer-use engines or copyleft projects.
- All new Rust dependencies must comply with `deny.toml` (permissive licenses only: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, CC0-1.0).

## Development Workflow

1. Keep pull requests focused on a single slice or well-scoped change.
2. Ensure all local checks pass before opening a PR:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo run --bin vanta-desk -- conformance
   ```
3. Update `schemas/v1/` and protocol tests whenever changing `vanta-desk-protocol` types.
4. List any platform gaps or unverified targets honestly in your PR description.
