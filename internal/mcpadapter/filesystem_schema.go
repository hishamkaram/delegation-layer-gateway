package mcpadapter

import (
	"reflect"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Registration owns this derived schema. FileEntry's custom encoder preserves
// the legacy relative key (including empty values) and omits it for device paths.
// TypeSchemas clones this fresh, closed entry shape into list and inspect output.
func filesystemOutputSchemaOptions(tool string) (*jsonschema.ForOptions, error) {
	switch tool {
	case "list_directory", "read_file", "inspect_git":
	default:
		return nil, nil
	}
	entry, err := jsonschema.For[protocol.FileEntry](nil)
	if err != nil {
		return nil, err
	}
	entry.Required = slices.DeleteFunc(entry.Required, func(name string) bool { return name == "relative_path_base64" })
	entry.OneOf = []*jsonschema.Schema{
		{Required: []string{"relative_path_base64"}, Not: anyPresent("path", "path_base64")},
		{Required: []string{"path_base64"}, Not: anyPresent("relative_path", "relative_path_base64")},
	}
	return &jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{reflect.TypeFor[protocol.FileEntry](): entry}}, nil
}
