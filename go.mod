module github.com/soprinter/go-sharenote/v2

go 1.26.11

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0
	github.com/flokiorg/go-flokicoin v0.25.12-alpha
	github.com/ohstr/nmilat v0.5.0-rc.55
	golang.org/x/crypto v0.58.0
	golang.org/x/net v0.62.0
	golang.org/x/text v0.43.0
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1
	google.golang.org/grpc v1.85.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/rs/zerolog v1.34.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

// v2.0.0-rc.1 shipped snp02/aux.go, a name Windows reserves: the Go proxy cannot zip it.
retract v2.0.0-rc.1
