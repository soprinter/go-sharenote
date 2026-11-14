package snp07

//go:generate protoc --proto_path=proto --go_out=snp07v1 --go_opt=paths=source_relative --go_opt=Msnp07.proto=github.com/soprinter/go-sharenote/v3/snp07/snp07v1 --go-grpc_out=snp07v1 --go-grpc_opt=paths=source_relative --go-grpc_opt=Msnp07.proto=github.com/soprinter/go-sharenote/v3/snp07/snp07v1 snp07.proto
