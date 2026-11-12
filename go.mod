module github.com/soprinter/go-sharenote

go 1.26.10

require (
	github.com/ohstr/nmilat v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.57.0
)

replace github.com/ohstr/nmilat => /u/flzpace/xgit/orgs/ohstr/nmilat

require (
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0 // indirect
	github.com/flokiorg/go-flokicoin v0.25.12-alpha // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/rs/zerolog v1.34.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

retract v0.1.0 // Retired version.
