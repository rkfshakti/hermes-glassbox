# Contributing to Glassbox

Thanks for helping. Glassbox is a security-sensitive Hermes Agent plugin, so changes go
through a small, strict process.

## Ground rules

- **Security issues are never public.** Use a private advisory, see [SECURITY.md](SECURITY.md).
- All changes land on `main` through a pull request. Direct pushes and force pushes are blocked.
- CI must pass, and every commit must be **signed** (GPG or SSH) and show *Verified*.
- History is linear: PRs are squash-merged.
- Release tags (`v*`) are immutable. Released versions are never rewritten.
- No new runtime dependencies without discussion: the plugin uses only the Python standard library.

## Development

```bash
git clone https://github.com/rkfshakti/hermes-glassbox
cd hermes-glassbox
python3 -m pytest -q
hermes plugins validate .      # if you have Hermes >= 0.22.3 installed
```

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Keep the change focused; add or update tests for any behaviour change.
3. Sign your commits: <https://docs.github.com/authentication/managing-commit-signature-verification>.
4. Fill in the PR template. Outside contributors' CI runs after a maintainer approves it.
5. The maintainer (@rkfshakti) reviews every PR.

By contributing you agree your work is licensed under the repository's MIT license and
that you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
