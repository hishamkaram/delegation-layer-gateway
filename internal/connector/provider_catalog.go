package connector

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// These DTOs follow Native's public ProviderResponse/Description declaration.
// Compiled support is advisory metadata; it never filters execution intent.
type nativeProviderResponse struct {
	SchemaVersion int                         `json:"schema_version"`
	Providers     []nativeProviderDescription `json:"providers"`
	Error         string                      `json:"error,omitempty"`
}
type nativeProviderDescription = domain.NativeProviderDescription

func (a *Adapter) providerCatalog(ctx context.Context, r request, owner *controlOwner) ([]protocol.NativeProviderCapability, error) {
	call := invocation{command: "providers", args: []string{"providers", "--json"}, config: r.config, directory: owner.temporary}
	response, err := a.run(ctx, call)
	if err != nil {
		return nil, err
	}
	if response.exitCode != 0 || response.Error != "" {
		return nil, ErrEvidence
	}
	providers := make([]protocol.NativeProviderCapability, 0, len(response.providerCatalog))
	for _, description := range response.providerCatalog {
		providers = append(providers, protocol.NativeProviderCapability{Provider: description.ID, SupportedModes: description.SupportedModes, SupportedOptions: description.SupportedOptions, RequiredOptions: description.RequiredOptions, Continuation: string(description.Continuation), Authentication: "unknown", ByteCwd: description.ByteCwd})
	}
	return providers, nil
}
