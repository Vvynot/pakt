## Summary

<!-- Concise summary of what this PR changes and why. -->

## Related Issues

<!-- Link related issues, e.g. Closes #123 -->

## Affected Crates / Areas

- [ ] `crates/core` (`protocol-analyzer-core`)
- [ ] `crates/paged-history` (`protocol-analyzer-paged-history`)
- [ ] `crates/desktop` (`protocol-analyzer-desktop`)
- [ ] `crates/cli` (`protocol-analyzer-cli`)
- [ ] `crates/agent` (`protocol-analyzer-agent`)
- [ ] `docs/` / `website/` / `.github/`

## Verification

<!-- Describe how you verified this change (platforms tested, commands run, synthetic fixtures used). -->

- [ ] `RUSTFLAGS="-D warnings" cargo check --workspace --bins --tests --locked`
- [ ] `cargo test --workspace --locked -- --test-threads=2`
- [ ] Tested affected UI / CLI / agent flows against synthetic captures

## Checklist

- [ ] No compiler warnings introduced under `-D warnings`
- [ ] Packet decoders remain panic-proof on truncated or malformed inputs
- [ ] Privilege boundaries and security model ([`SECURITY.md`](https://github.com/Vvynot/pakt/blob/main/SECURITY.md)) are preserved
- [ ] Documentation updated where user-visible behavior changed
- [ ] No real packet captures, private hostnames, or credentials included in the diff
