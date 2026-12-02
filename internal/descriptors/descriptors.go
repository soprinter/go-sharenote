// Package descriptors gives the shared protos' descriptors — every message's fields, every enum's values and every
// service's methods of sharenote.types.v1, sharenote.snp03.v1 and sharenote.snp07.v1 — as plain JSON values: the
// vector file descriptors.json (P3 R1 EXT-04). SDKs whose message tables are written by hand (sharenotejs,
// sharenotelib) must equal it exactly, so a field added, renumbered or retyped in one SDK alone fails their tests; the
// snps checker compares it with the .proto text.
package descriptors

import (
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/soprinter/go-sharenote/v2/snp03/snp03v1"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types/typesv1"
)

// Files are the shared proto files, in the order the vector lists them.
func Files() []protoreflect.FileDescriptor {
	return []protoreflect.FileDescriptor{
		typesv1.File_sharenote_types_v1_types_proto,
		snp03v1.File_sharenote_snp03_v1_snp03_proto,
		snp07v1.File_sharenote_snp07_v1_snp07_proto,
	}
}

type obj = map[string]any

// All returns {"files": [{"path", "package", "messages", "enums", "services"}]}. A message is {"name" (full),
// "fields": [{"name", "number", "label" (repeated, optional — proto3 explicit presence —, or singular), "type"
// (a scalar's proto name, or the full name of a message or enum), "oneof" (its oneof's name, or null)}]} in
// declaration order; nested messages and enums are listed after their parent, by full name. An enum is {"name",
// "values": [[name, number]…]}; a service {"name", "methods": [{"name", "input", "output", "client_streaming",
// "server_streaming"}]}.
func All() map[string]any {
	files := []any{}
	for _, fd := range Files() {
		msgs, enums := []any{}, []any{}
		var walk func(ms protoreflect.MessageDescriptors, es protoreflect.EnumDescriptors)
		walk = func(ms protoreflect.MessageDescriptors, es protoreflect.EnumDescriptors) {
			for i := 0; i < es.Len(); i++ {
				enums = append(enums, enum(es.Get(i)))
			}
			for i := 0; i < ms.Len(); i++ {
				m := ms.Get(i)
				msgs = append(msgs, message(m))
				walk(m.Messages(), m.Enums())
			}
		}
		walk(fd.Messages(), fd.Enums())
		svcs := []any{}
		for i := 0; i < fd.Services().Len(); i++ {
			s := fd.Services().Get(i)
			ms := []any{}
			for j := 0; j < s.Methods().Len(); j++ {
				m := s.Methods().Get(j)
				ms = append(ms, obj{"name": string(m.Name()), "input": string(m.Input().FullName()), "output": string(m.Output().FullName()),
					"client_streaming": m.IsStreamingClient(), "server_streaming": m.IsStreamingServer()})
			}
			svcs = append(svcs, obj{"name": string(s.FullName()), "methods": ms})
		}
		files = append(files, obj{"path": fd.Path(), "package": string(fd.Package()), "messages": msgs, "enums": enums, "services": svcs})
	}
	return obj{"files": files}
}

func enum(e protoreflect.EnumDescriptor) obj {
	vs := []any{}
	for i := 0; i < e.Values().Len(); i++ {
		v := e.Values().Get(i)
		vs = append(vs, []any{string(v.Name()), int32(v.Number())})
	}
	return obj{"name": string(e.FullName()), "values": vs}
}

func message(m protoreflect.MessageDescriptor) obj {
	fs := []any{}
	for i := 0; i < m.Fields().Len(); i++ {
		f := m.Fields().Get(i)
		label := "singular"
		switch {
		case f.Cardinality() == protoreflect.Repeated:
			label = "repeated"
		case f.HasOptionalKeyword():
			label = "optional"
		}
		var typ string
		switch f.Kind() {
		case protoreflect.MessageKind, protoreflect.GroupKind:
			typ = string(f.Message().FullName())
		case protoreflect.EnumKind:
			typ = string(f.Enum().FullName())
		default:
			typ = f.Kind().String()
		}
		var oneof any
		if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() {
			oneof = string(o.Name())
		}
		fs = append(fs, obj{"name": string(f.Name()), "number": int32(f.Number()), "label": label, "type": typ, "oneof": oneof})
	}
	return obj{"name": string(m.FullName()), "fields": fs}
}
