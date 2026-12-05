package routing

import (
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestControlMetadataAcceptsFullReadResponseMeasurements(t *testing.T) {
	for _, operation := range []protocol.Operation{protocol.NativeTaskReadOp, protocol.NativeCatalogReadOp, protocol.Status} {
		for _, responseBytes := range []int{1 << 20, (1 << 20) + 1, 8 << 20} {
			metadata := observedReplyMetadata(operation, 1<<20, responseBytes)
			if err := metadata.Validate(); err != nil {
				t.Fatalf("valid %s response measurement %d rejected: %v", operation, responseBytes, err)
			}
			if metadata.EncodedResponseFrameBytes != responseBytes {
				t.Fatal("response measurement was rewritten")
			}
		}
		if observedReplyMetadata(operation, 1024, (8<<20)+1).Validate() == nil {
			t.Fatalf("%s response measurement exceeded the encoded protocol maximum", operation)
		}
		if observedReplyMetadata(operation, (1<<20)+1, 2<<20).Validate() == nil {
			t.Fatalf("%s read widened the request measurement limit", operation)
		}
	}
}

func TestControlMetadataKeepsAdmissionAndProtectedResponseLimits(t *testing.T) {
	for _, operation := range []protocol.Operation{protocol.Admit, protocol.Continue, protocol.Cancel, protocol.FenceAbsent} {
		if err := observedReplyMetadata(operation, 1<<20, 1<<20).Validate(); err != nil {
			t.Fatalf("historical %s measurement rejected: %v", operation, err)
		}
		if observedReplyMetadata(operation, 1<<20, (1<<20)+1).Validate() == nil {
			t.Fatalf("%s response measurement acquired the read allowance", operation)
		}
		if observedReplyMetadata(operation, (1<<20)+1, 1<<20).Validate() == nil {
			t.Fatalf("%s request measurement acquired the read allowance", operation)
		}
	}
}

func observedReplyMetadata(operation protocol.Operation, requestBytes, responseBytes int) ControlMetadata {
	return ControlMetadata{
		Class: ControlClass(operation), Actor: PrincipalActor,
		Authorization: Allowed, Recheck: Allowed, Transport: ReplyReceived,
		TransferSnapshot: TransferSnapshot{
			WriteState: WriteCompleted, EncodedRequestFrameBytes: requestBytes,
			EncodedResponseFrameBytes: responseBytes, ResponseKnown: true,
		},
	}
}
