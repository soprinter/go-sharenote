package snp07

// The proto's import path is sharenote/snp07/v1/snp07.proto (proto_path proto, plus types/proto for
// sharenote.types.v1); proto/google/rpc/error_details.proto is a compile-only copy of googleapis' ErrorInfo.
//go:generate protoc --proto_path=proto --proto_path=../types/proto --go_out=. --go_opt=module=github.com/soprinter/go-sharenote/v2/snp07 --go_opt=Msharenote/types/v1/types.proto=github.com/soprinter/go-sharenote/v2/types/typesv1 --go-grpc_out=. --go-grpc_opt=module=github.com/soprinter/go-sharenote/v2/snp07 --go-grpc_opt=Msharenote/types/v1/types.proto=github.com/soprinter/go-sharenote/v2/types/typesv1 sharenote/snp07/v1/snp07.proto
