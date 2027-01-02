module github.com/tamtunnel/pqc-scan

go 1.27

// Go stdlib only. Zero third-party dependencies.
// Go 1.27 is required for crypto/mldsa (ML-DSA-65 dual-signing of
// the registry feed, v1.4). X25519MLKEM768 has been offered by
// default since go 1.24; the 1.27 floor is the signing package,
// not TLS.
