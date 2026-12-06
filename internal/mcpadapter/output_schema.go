package mcpadapter

import (
	"reflect"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Registration owns these fresh schema options. Native task byte ranges use
// encoding/json's base64 string (or null for nil), rather than a JSON array.
// TypeSchemas clones schema nodes into each immutable tool output schema.
func outputSchemaOptions[Out any](tool string) (*jsonschema.ForOptions, error) {
	if reflect.TypeFor[Out]() == reflect.TypeFor[NativeTaskData]() {
		return &jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
			reflect.TypeFor[[]byte](): {Types: []string{"null", "string"}},
		}}, nil
	}
	// FileEntry's custom encoder retains the legacy relative key (including
	// empty values) and omits it for device paths.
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
