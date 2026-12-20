# Tailscale hybrid WireGuard interoperability

This host test uses the upstream `wireguard-go` revision pinned in
[Tailscale v1.106.5](https://github.com/tailscale/tailscale/blob/v1.106.5/go.mod).
Run from the repository root on Linux or macOS with Rust and Go 1.26 or newer.

```sh
cargo build --locked --manifest-path vendor/wireguard-sans-io/Cargo.toml \
  --target-dir target/ts-wireguard-interop --example interop_tailscale
export TAILTEC_WG_PEER="$PWD/target/ts-wireguard-interop/debug/examples/interop_tailscale"
(cd scripts/ts-wireguard-interop && go test -mod=readonly -timeout=60s -v -count=1)
```

The test generates temporary peer keys, connects over loopback UDP and injects
IPv4 packets through an in-memory TUN. The upstream UDP bind opens an ephemeral
wildcard port even though both fixture peers send to loopback addresses.
Each implementation takes a turn initiating. For each role, the test verifies the upstream hybrid session
counter and compares the plaintext in both directions before and after a
forced rekey on the same connection. It takes around 11 seconds to respect
the implementations' handshake pacing. No Tailscale account, administrator
privileges or physical TUN device are required.
