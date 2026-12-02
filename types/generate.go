package types

// The proto's import path is sharenote/types/v1/types.proto (proto_path types/proto), unique in any binary's
// registry; protos that use these types import it by that path.
//go:generate protoc --proto_path=proto --go_out=. --go_opt=module=github.com/soprinter/go-sharenote/v2/types --go_opt=Msharenote/types/v1/types.proto=github.com/soprinter/go-sharenote/v2/types/typesv1 sharenote/types/v1/types.proto
