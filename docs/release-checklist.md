# Release Checklist (Agent-First Write GA)

## Required Quality Gates

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test`
- `cargo test --test agent_first_cli`

## Release Tagging

- Use fork-distinct `agent-v<semver>` tags (for example, `agent-v0.6.0`) configured under `[package.metadata.release]` in `Cargo.toml` so fork releases never collide with upstream `vX.Y.Z` tags.
- The CI `detect-release-tag` job only triggers releases for tags matching `^agent-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`.

## Security Gates

- Run `./scripts/security-regression.sh`; it runs `cargo test --test agent_first_cli`, `cargo test --test write_api_contract`, and `cargo test --lib`, plus global/login `--help` checks for stdin-only secret flags and legacy-flag rejection.
- `cargo audit` and `cargo deny check all` pass with documented advisory exceptions.
- Secret-bearing flags remain absent (`--password`, `--client-secret`).
- Write command failures emit structured JSON without plaintext payload leakage.
- Profile lock and atomic config write tests pass.
- Conflict and permission-negative write tests pass.

## Docs Gates

- README reflects current CLI interface and stdin secret handling.
- AGENT_GUIDE.md reflects current write retry and tenancy behavior.
- JSON schemas under `docs/schemas/` match live output contracts.
- Documentation covers:
  - `write move --clear-folder`, including preservation of the existing folder when `--folder-id` is omitted.
  - POSIX single-quoted `--format env` output.
  - Exact or dot-boundary subdomain URI host matching, empty-query and lookalike-host rejection, and checks of all URIs on an item.
  - PBKDF2-SHA256-only KDF support with explicit Argon2id rejection.
  - Soft-deleted/trashed item exclusion and `run` rejection of `--name` combined with positional selectors.

## Residual Risk Acknowledgment

- Cryptographic correctness relies on compatibility with Vaultwarden encryption string format.
- Organization write behavior depends on server-side permissions and policy enforcement.
- Bulk import/share/attachments are intentionally out of initial write GA scope.
