package connector

import (
	"context"
	"errors"
)

// publicationGuard is an immutable local check carried by one joined control.
// Profile remains the sole policy writer. The service holds its lease through
// its bounded transport handoff; no callback or path enters the wire DTO.
type publicationGuard struct {
	adapter  *Adapter
	request  request
	rootOnly bool
}

func (g *publicationGuard) Lock(ctx context.Context) (func() error, error) {
	var release func() error
	var err error
	if g.rootOnly {
		release, err = g.request.rootReadGuard(ctx)
	} else {
		release, err = g.request.metadataOutputGuard(ctx)
	}
	if err != nil {
		return nil, err
	}
	g.adapter.mu.RLock()
	if g.adapter.config.generation != g.request.config.generation {
		g.adapter.mu.RUnlock()
		return nil, errors.Join(ErrConflict, release())
	}
	return func() error { g.adapter.mu.RUnlock(); return release() }, nil
}
