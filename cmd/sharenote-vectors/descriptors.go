package main

import "github.com/soprinter/go-sharenote/v3/internal/descriptors"

// descriptors.json: the SDK's own descriptors of the shared protos (internal/descriptors), whatever the file holds —
// {"files": […]} in the file's layout. A JS or Python SDK prints its hand-written tables in that layout.
func descriptorsFile([]byte) (obj, error) {
	return obj{"files": descriptors.All()["files"]}, nil
}
