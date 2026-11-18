package snp03

// The proto's import path is sharenote/snp03/v1/snp03.proto (proto_path snp03/proto, with types/proto for the shared
// types it imports).
//go:generate protoc --proto_path=proto --proto_path=../types/proto --go_out=. --go_opt=module=github.com/soprinter/go-sharenote/v3/snp03 --go_opt=Msharenote/snp03/v1/snp03.proto=github.com/soprinter/go-sharenote/v3/snp03/snp03v1 --go_opt=Msharenote/types/v1/types.proto=github.com/soprinter/go-sharenote/v3/types/typesv1 sharenote/snp03/v1/snp03.proto
