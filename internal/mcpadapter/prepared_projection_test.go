package mcpadapter

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func TestPreparedProjectionValidatesIdentityAndExpiryWithoutNewTimePolicy(t *testing.T) {
	past := time.Date(2026, 11, 21, 13, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, operation, task string
		expires               time.Time
		valid                 bool
	}{
		{"past_replay", "operation", strings.Repeat("a", 32), past, true},
		{"missing_operation", "", strings.Repeat("a", 32), past, false},
		{"invalid_task", "operation", "not-a-task", past, false},
		{"missing_expiry", "operation", strings.Repeat("a", 32), time.Time{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := domain.PreparedOperation{Correlation: domain.Correlation{Operation: domain.OperationID(test.operation), Task: domain.TaskID(test.task)}, ExpiresAt: test.expires}
			result, err := projectPrepared(input)
			if test.valid {
				check(t, err)
				if result.OperationID != test.operation || result.TaskID != test.task || !result.ExpiresAt.Equal(test.expires) {
					t.Fatal("projection changed historical prepared identity")
				}
			} else if err == nil || classify(err).Code != "evidence_invalid" || result != (Prepared{}) {
				t.Fatal("malformed producer fields became a valid preparation")
			}
		})
	}
}

type malformedLegacyPreparation struct {
	Operations
	calls int
}

func (b *malformedLegacyPreparation) Prepare(context.Context, domain.Actor, domain.Destination, domain.FrozenRequest) (domain.PreparedOperation, error) {
	b.calls++
	return domain.PreparedOperation{Correlation: domain.Correlation{Operation: "operation", Task: domain.TaskID(strings.Repeat("a", 32))}}, nil
}

func TestLegacyPreparationRejectsMalformedProducerProjectionWithoutSendingWork(t *testing.T) {
	backend := &malformedLegacyPreparation{}
	f := newConfiguredFixture(t, 0, nil, func(options *Options) { backend.Operations = options.Operations; options.Operations = backend })
	result := f.call(t, f.session(t, "dispatch"), "prepare_dispatch", args(t, prepareFixture("literal brief")))
	expectError[Prepared](t, result, "evidence_invalid")
	assertPublic(t, result)
	if backend.calls != 1 || len(f.link.commands) != 0 {
		t.Fatal("malformed preparation retried or sent Native work")
	}
}
