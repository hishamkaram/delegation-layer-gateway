package protocol

import (
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func validNativeStatusErrorContext() NativeStatusErrorContext {
	id, spec, evidence := strings.Repeat("1", 32), strings.Repeat("2", 64), strings.Repeat("3", 64)
	outcome := &domain.NativeTaskOutcomeRecord{SchemaVersion: 1, RootID: strings.Repeat("4", 32), TaskID: id, SpecSHA256: spec, MetaSHA256: strings.Repeat("5", 64), EvidenceSHA256: evidence, Verdict: "committed", Payload: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("6", 64), Length: 17}}
	return NativeStatusErrorContext{Root: WireContextGuard("native-root"), TaskID: id, SpecSHA256: spec, RefreshFailed: true, Facts: domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "committed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Outcome: outcome, EvidenceSHA256: evidence}}
}

func TestNativeStatusErrorContextRequiresAcceptedMatchingEvidence(t *testing.T) {
	value := validNativeStatusErrorContext()
	if value.ValidateFor(value.Root, value.TaskID, value.SpecSHA256) != nil {
		t.Fatal("valid independently accepted outcome rejected")
	}
	for _, mutate := range []func(*NativeStatusErrorContext){
		func(o *NativeStatusErrorContext) { o.RefreshFailed = false },
		func(o *NativeStatusErrorContext) { o.TaskID = strings.Repeat("9", 32) },
		func(o *NativeStatusErrorContext) { o.SpecSHA256 = strings.Repeat("9", 64) },
		func(o *NativeStatusErrorContext) { o.Facts.Outcome = nil },
		func(o *NativeStatusErrorContext) { o.Facts.EvidenceSHA256 = strings.Repeat("9", 64) },
		func(o *NativeStatusErrorContext) { o.Facts.ObservedAt = "undated" },
		func(o *NativeStatusErrorContext) { o.Facts.Outcome.Payload.Length = -1 },
	} {
		bad := validNativeStatusErrorContext()
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("unvalidated or mismatched context acquired accepted-outcome semantics")
		}
	}
	if value.ValidateFor(WireContextGuard("other-root"), value.TaskID, value.SpecSHA256) == nil {
		t.Fatal("error context crossed root authority")
	}
}

func TestNativeStatusErrorContextStaysInsideVersionAndResponseBounds(t *testing.T) {
	value := validNativeStatusErrorContext()
	reply := Reply{Operation: Status, Error: &Failure{Code: "pending", LastObservation: &value}}
	if reply.ValidateVersion(WireVersion3) != nil || reply.ValidateVersion(WireVersion2) == nil || reply.ValidateVersion(Version) == nil {
		t.Fatal("error context crossed a closed wire version")
	}
	reply.Body = []byte(`{}`)
	if reply.ValidateVersion(WireVersion3) == nil {
		t.Fatal("error context permitted a simultaneous success body")
	}
	reply.Body = nil
	reply.Operation = Admit
	if reply.ValidateVersion(WireVersion3) == nil {
		t.Fatal("non-status operation acquired error-context semantics")
	}
	reply.Operation = NativeTaskReadOp
	value.Facts.Outcome.Diagnostics = []domain.NativeTaskOutputDiagnostic{{Message: strings.Repeat("x", ReplyBodyLimit(WireVersion3, NativeTaskReadOp))}}
	if reply.ValidateVersion(WireVersion3) == nil {
		t.Fatal("error context exceeded the existing read response allowance")
	}
}
