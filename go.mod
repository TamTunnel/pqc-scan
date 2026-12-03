module github.com/tamtunnel/pqc-scan

go 1.24

// Go stdlib only. No third-party dependencies in v0.1.
// Toolchain on this machine is go1.26.0 at ~/go/bin/go (not on PATH).
// The `go` line (1.24), not the toolchain, controls the TLS default:
// X25519MLKEM768 is offered by default from go 1.24.
