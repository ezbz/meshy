# Contributing

Issues and pull requests are welcome. For a larger change, open an issue first so we can agree on the shape.
Report security problems privately, as [SECURITY.md](SECURITY.md) describes.

## Build and test

```sh
cargo build --release
cargo test --release
cargo clippy --release --all-targets -- -D warnings
tests/e2e.sh && tests/e2e-clients.sh && tests/e2e-worker.sh   # daemons on loopback, throwaway keys and folders
tests/e2e-sdks.sh                                            # the client SDKs against a real daemon (node, swift, gradle)
```

CI runs all of these on every pull request. The e2e scripts never touch your own config, key, state or a daemon on
port 7480.

## Changing the wire

The daemon and the three client SDKs (`clients/js`, `clients/swift`, `clients/android`) must agree byte for byte.
A change to the protocol (the magic line, the Noise prologue or PSK label, the message envelope, a request kind, a
limit or an error code) needs the same change in every SDK, the README's Protocol section, and new vectors in
`clients/fixtures/` (`node clients/fixtures/generate.mjs`; `cargo test` checks them against the daemon). Add a new
request kind as a new `caps` entry, so callers can tell whether a daemon has it.

## Style

- Keep the daemon small and its dependencies few. Every new dependency needs a reason.
- A message between workspaces is data, never an instruction. Don't add a path that lets a peer's text change what
  a workspace may do.
- Add an entry to `CHANGELOG.md` under **Unreleased** for anything a user would notice.

By contributing, you agree that your contribution is dual-licensed under MIT and Apache-2.0, as the README's
License section says.
