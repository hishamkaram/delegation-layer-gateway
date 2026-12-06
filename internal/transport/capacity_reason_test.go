package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestTransportIngressPressureNamesTheSharedReceiveOwner(t *testing.T) {
	for _, eof := range []bool{false, true} {
		t.Run(fmt.Sprintf("eof=%t", eof), func(t *testing.T) {
			b := &budget{}
			if !b.acquireReceive(ReceiveBufferBytesV3) {
				t.Fatal("could not reserve shared receive pressure")
			}
			defer b.releaseReceive(ReceiveBufferBytesV3)
			buffer := &receiveBuffer{budget: b, limit: protocol.MaxFrameBytesV3}
			defer buffer.close()
			var err error
			if eof {
				err = buffer.checkEOF(bytes.NewReader(nil))
			} else {
				err = buffer.grow()
			}
			assertCapacityReason(t, err, "transport_receive_bytes_full")
			if buffer.data != nil || buffer.charged != 0 || b.receiving != ReceiveBufferBytesV3 {
				t.Fatal("denied allocation changed shared receive custody")
			}
		})
	}
}

func TestTransportConnectionLimitReportsOnlyTheObservedGuard(t *testing.T) {
	h := &Server{ctx: t.Context(), sessions: make(map[domain.DeviceID]*session)}
	for i := range MaxDevices {
		h.sessions[domain.DeviceID(fmt.Sprintf("capacity-device-%d", i))] = nil
	}
	certificate := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("capacity-fixture-public-key")}
	ref := domain.CredentialRef{Device: "capacity-new-device", Epoch: "capacity-epoch", Generation: 1}
	credential := domain.Credential{Ref: ref, Mode: domain.Regular, PublicKeyHash: domain.Hash(certificate.RawSubjectPublicKeyInfo)}
	if s, err := h.add(certificate, ref, credential); s != nil {
		t.Fatal("full connection owner acquired a session")
	} else {
		assertCapacityReason(t, err, "transport_connections_full")
	}
	ref.Device = "capacity-device-0"
	credential.Ref = ref
	if _, err := h.add(certificate, ref, credential); !errors.Is(err, ErrConflict) || errors.Is(err, ErrCapacity) {
		t.Fatal("capacity masked the earlier duplicate-device guard", err)
	}
	h.closed = true
	if _, err := h.add(certificate, ref, credential); !errors.Is(err, ErrOffline) || errors.Is(err, ErrCapacity) {
		t.Fatal("capacity masked the earlier offline guard", err)
	}
	if len(h.sessions) != MaxDevices {
		t.Fatal("refusal changed connection ownership")
	}
}

func assertCapacityReason(t *testing.T, err error, reason string) {
	t.Helper()
	var detail *CapacityError
	if !errors.Is(err, ErrCapacity) || !errors.As(err, &detail) || detail.ReasonCode() != reason {
		t.Fatalf("transport denial lost its owner reason %s: %v", reason, err)
	}
	if _, ok := err.(interface{ Unwrap() []error }); ok {
		t.Fatal("capacity observation became an ambiguous wrapper")
	}
}

func TestTransportCountOwnersNameFullPoolAndPreserveProtectedHeadroom(t *testing.T) {
	s := &session{jobs: make(map[*writeJob]struct{}), pending: make(map[string]*Reservation)}
	for range QueueFrames - ProtectedFrames {
		s.jobs[&writeJob{class: ordinaryTraffic}] = struct{}{}
	}
	assertCapacityReason(t, s.jobCapacity(ordinaryTraffic), "transport_ordinary_jobs_full")
	if err := s.jobCapacity(protectedTraffic); err != nil {
		t.Fatal("ordinary jobs consumed protected slots")
	}
	for range ProtectedFrames {
		s.jobs[&writeJob{class: protectedTraffic}] = struct{}{}
	}
	assertCapacityReason(t, s.jobCapacity(protectedTraffic), "transport_jobs_full")
	for job := range s.jobs {
		job.reservation = &Reservation{binding: replyBinding{class: job.class}}
	}
	assertCapacityReason(t, s.correlationCapacity(ordinaryTraffic), "transport_correlations_full")
	for job := range s.jobs {
		if job.class == protectedTraffic {
			delete(s.jobs, job)
		}
	}
	assertCapacityReason(t, s.correlationCapacity(ordinaryTraffic), "transport_ordinary_correlations_full")
	if err := s.correlationCapacity(protectedTraffic); err != nil {
		t.Fatal("ordinary correlations consumed protected slots")
	}
}

func TestTransportByteOwnerNamesDeviceGlobalAndLegacyDenial(t *testing.T) {
	for _, tc := range []struct {
		reason         string
		version, limit int
	}{
		{"transport_device_bytes_full", protocol.WireVersion3, DeviceQueueBytesV3 - ProtectedDeviceBytes},
		{"transport_global_bytes_full", protocol.WireVersion3, GlobalQueueBytesV3 - ProtectedGlobalBytes},
		{"transport_legacy_bytes_full", protocol.WireVersion2, GlobalQueueBytes - ProtectedGlobalBytes},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			b := &budget{}
			sessions := fillCapacityBytes(t, b, tc.version, tc.limit)
			target := &session{wireVersion: tc.version}
			if tc.reason == "transport_device_bytes_full" {
				target = sessions[0]
			}
			assertCapacityReason(t, b.acquire(target, 1, ordinaryTraffic), tc.reason)
			for _, s := range sessions {
				b.release(s, s.bytes)
			}
			if b.used != 0 || b.legacyUsed != 0 {
				t.Fatal("diagnostic refusal leaked byte custody")
			}
		})
	}
}

func fillCapacityBytes(t *testing.T, b *budget, version, remaining int) []*session {
	t.Helper()
	deviceLimit := DeviceQueueBytes
	if version == protocol.WireVersion3 {
		deviceLimit = DeviceQueueBytesV3
	}
	var sessions []*session
	for remaining > 0 {
		s := &session{wireVersion: version}
		size := min(remaining, deviceLimit-ProtectedDeviceBytes)
		if err := b.acquire(s, size, ordinaryTraffic); err != nil {
			t.Fatal("could not reserve byte pressure", err)
		}
		sessions = append(sessions, s)
		remaining -= size
	}
	return sessions
}

func TestOutboundEncoderSizeKeepsPermanentIdentity(t *testing.T) {
	frame := protocol.Frame{Version: 1, Type: protocol.Request, RequestID: "g:1", Generation: protocol.Generation{BootEpoch: "boot", Counter: 1}, TTLMillis: 1000, Payload: payload(t, strings.Repeat("x", protocol.MaxFrameBytes-32))}
	if _, err := protocol.EncodeFrameVersion(frame, 1); !errors.Is(err, protocol.ErrTooLarge) {
		t.Fatal("fixture did not reach sole outbound encoder bound", err)
	}
	if _, err := encodeReservedFrame(frame, 1, ordinaryTraffic); !errors.Is(err, protocol.ErrTooLarge) || errors.Is(err, ErrCapacity) {
		t.Fatal("outbound fixed size became occupancy or ambiguous protocol wrapper", err)
	}
}

func TestTransportRejectConsumerEnforcesNegotiatedMetadataVersion(t *testing.T) {
	for _, version := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			f, client := capacityVersionClient(t, version)
			frame := inspect(t)
			frame.Version = version
			r, err := f.hub.Reserve(t.Context(), "device-one", frame)
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Publish(t.Context(), allowed); err != nil {
				t.Fatal(err)
			}
			received, err := client.Receive(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			failure := rejectCapacityForVersion(t, received, version)
			response, err := r.Await(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			assertCapacityResponseVersion(t, response, version, failure)
		})
	}
}

func capacityVersionClient(t *testing.T, version int) (*fixture, *Client) {
	t.Helper()
	var f *fixture
	var client *Client
	if version == 3 {
		f, client = v3ReadClient(t, false)
	} else {
		f, client = negotiatedVersionClient(t, version)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := f.hub.WaitReady(ctx, "device-one"); err != nil {
		t.Fatal(err)
	}
	return f, client
}

func rejectCapacityForVersion(t *testing.T, received *Received, version int) protocol.Failure {
	t.Helper()
	failure := protocol.Failure{Code: "resource_limit", Retryable: true, Component: "connector", Stage: "intake", ReasonCode: "connector_ordinary_intake_queue_full", NextAction: "retry_later"}
	if version != 3 {
		if err := received.Reject(t.Context(), failure); !errors.Is(err, ErrProtocol) {
			t.Fatal("legacy transport accepted v3 metadata", err)
		}
		received.session.mu.Lock()
		consumed := received.replied || received.released || received.claimed
		received.session.mu.Unlock()
		if consumed {
			t.Fatal("invalid negotiated reply consumed the received control")
		}
		failure = protocol.Failure{Code: "resource_limit", Retryable: true}
	}
	if err := received.Reject(t.Context(), failure); err != nil {
		t.Fatal(err)
	}
	return failure
}

func assertCapacityResponseVersion(t *testing.T, response protocol.Frame, version int, failure protocol.Failure) {
	t.Helper()
	var reply protocol.Reply
	if err := protocol.DecodeStrictVersion(response.Payload, &reply, protocol.MaxFrameBytes, version); err != nil {
		t.Fatal(err)
	}
	if reply.ValidateVersion(version) != nil || reply.Error == nil || *reply.Error != failure || response.Version != version {
		t.Fatal("negotiated refusal shape changed")
	}
}

func TestTransportReceiveOwnerNamesQueueAndCountLimitsWithoutTakingControl(t *testing.T) {
	for _, queuePressure := range []bool{true, false} {
		queueSize, count := QueueFrames+1, QueueFrames-ProtectedFrames
		if queuePressure {
			queueSize, count = 1, 1
		}
		s := newSession(t.Context(), Settings{}, time.Now, &budget{}, make(chan *Received, queueSize))
		t.Cleanup(s.cancel)
		for i := range count {
			receiveCapacityFrame(t, s, protocol.ContextInspect, i+1, "")
		}
		want := "transport_ordinary_received_controls_full"
		if queuePressure {
			want = "transport_intake_queue_full"
		}
		receiveCapacityFrame(t, s, protocol.ContextInspect, count+1, want)
		if !queuePressure {
			assertProtectedReceiveCapacity(t, s, count)
		}
		for len(s.incoming) > 0 {
			if err := (<-s.incoming).Discard(); err != nil {
				t.Fatal(err)
			}
		}
		if len(s.received) != 0 || s.bytes != 0 || s.budget.used != 0 {
			t.Fatal("denied intake lost or leaked transport custody")
		}
	}
}

func receiveCapacityFrame(t *testing.T, s *session, operation protocol.Operation, id int, reason string) {
	t.Helper()
	frame := inspect(t)
	if operation == protocol.Cancel {
		frame = protectedControl(t, operation)
	}
	frame.RequestID = fmt.Sprintf("g:%d", id)
	frame.Generation = protocol.Generation{BootEpoch: "boot", Counter: 1}
	data, err := protocol.EncodeFrameVersion(frame, s.wireVersion)
	if err != nil {
		t.Fatal("invalid receiver boundary fixture", err)
	}
	err = s.receive(frame, len(data), time.Now())
	if reason != "" {
		assertCapacityReason(t, err, reason)
	} else if err != nil {
		t.Fatal(err)
	}
}

func assertProtectedReceiveCapacity(t *testing.T, s *session, ordinary int) {
	t.Helper()
	for i := range ProtectedFrames {
		receiveCapacityFrame(t, s, protocol.Cancel, ordinary+i+1, "")
	}
	receiveCapacityFrame(t, s, protocol.Cancel, QueueFrames+1, "transport_received_controls_full")
}
