# channelauth

A Rust test client and server for mutually authenticated QUIC. The TLS 1.3
profile uses pure ML-KEM-768, `TLS_AES_256_GCM_SHA384`, and padded Falcon-512
`CertificateVerify` with experimental signature scheme `0xfefe`.

Each process generates a fresh Falcon identity and self-signed certificate.
Private keys stay in memory. The programs exchange only public keys through a
trusted directory and pin the opposite key before connecting. Use a fresh
directory that only the test operator can write for each run. Both processes
must be able to access it.

```sh
cargo build
run_dir=$(mktemp -d)
./target/debug/server --identity-dir "$run_dir" &
./target/debug/client --identity-dir "$run_dir" --count 10
```

Omit `--count` to ping until Ctrl-C. The server stays up until stopped. Use
`--listen` on the server and matching `--server` on the client to change the
destination. The client can set its source address with `--bind`. Each
bidirectional stream carries one ping and its byte-for-byte pong.

## QUIC connection benchmark

```sh
cargo build --release
run_dir=$(mktemp -d)
./target/release/server --identity-dir "$run_dir" --cores 2 &
./target/release/bench --identity-dir "$run_dir" --concurrency 128 --duration 10
```

The client performs a fresh mutual TLS handshake for every attempt and closes
each connection after one pong. The pong confirms that the server accepted the
client certificate. The reported rate includes that round trip. Increase
`--concurrency` to keep more attempts in flight, or add `--endpoints 4` to spread
them across four client UDP sockets. The summary distinguishes completions,
failures, timeouts, and attempts still in flight when the measurement ended.

`--cores N` sets the number of Tokio workers on the server. On Linux it also
pins the server to the first N logical CPUs in its current affinity mask. Use
`taskset` when you need to choose the exact CPU IDs. On other platforms this
option controls worker count only. Use a fresh identity directory for each run.
