package gateway

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type RemoteError struct {
	Failure      protocol.Failure
	NativeSource *NativeErrorSource
}

func (e *RemoteError) Error() string { return e.Failure.Code }

func (s *Service) acceptReply(ctx context.Context, actor domain.Actor, c domain.Correlation, transmission domain.Transmission, reply protocol.Reply, scope domain.Scope, cancellation domain.CancellationID) (domain.OperationView, error) {
	view, _, err := s.acceptObservation(ctx, actor, c, transmission, reply, scope, cancellation, domain.Digest{})
	return view, err
}

// acceptObservation returns fresh wire evidence only after its dated projection
// has passed authorization, binding and Registry continuity checks.
func (s *Service) acceptObservation(ctx context.Context, actor domain.Actor, c domain.Correlation, transmission domain.Transmission, reply protocol.Reply, scope domain.Scope, cancellation domain.CancellationID, expectedSpec domain.Digest) (domain.OperationView, protocol.TaskObservation, error) {
	if reply.Validate() != nil {
		return domain.OperationView{}, protocol.TaskObservation{}, domain.Reject(domain.EvidenceInvalid)
	}
	if err := s.authorizeCorrelation(ctx, actor, c, scope); err != nil {
		s.observeAuthorizationFailure(actor, reply.Operation, err)
		return domain.OperationView{}, protocol.TaskObservation{}, err
	}
	if reply.Error != nil {
		failure, err := operationStatusFailure(c, transmission, reply, scope, expectedSpec)
		if err != nil {
			return domain.OperationView{}, protocol.TaskObservation{}, err
		}
		return domain.OperationView{}, protocol.TaskObservation{}, failure
	}
	var observation protocol.TaskObservation
	if err := protocol.DecodeReplyBody(reply.Body, &observation, protocol.WireVersion3, reply.Operation); err != nil {
		return domain.OperationView{}, protocol.TaskObservation{}, domain.Reject(domain.EvidenceInvalid)
	}
	if observation.Validate() != nil || !observationMatches(observation, c) {
		return domain.OperationView{}, protocol.TaskObservation{}, domain.Reject(domain.EvidenceInvalid)
	}
	cache, err := ObservationFromReply(reply, observation, cancellation, s.now())
	if err != nil {
		return domain.OperationView{}, protocol.TaskObservation{}, err
	}
	view, err := s.store.ApplyResolution(ctx, domain.ValidatedResolution{ValidatedObservation: domain.ValidatedObservation{Correlation: c, Connection: transmission.Connection, Credential: transmission.Credential, Observation: cache, Now: s.now()}, DurableRequest: cache.Kind != domain.Unknown})
	if err != nil {
		return view, protocol.TaskObservation{}, err
	}
	return view, observation, nil
}

func observationKind(reply protocol.Reply, observation protocol.TaskObservation, cancellation domain.CancellationID) domain.ObservationKind {
	kind := domain.Unknown
	if observation.Resolution == "permanently_refused" {
		kind = domain.Refused
	}
	if observation.Resolution == "existing" {
		kind = domain.Existing
	}
	// Publication precedes worker Wait in Delegate. Accepted bytes never
	// substitute for canonical execution closure when releasing a reservation.
	if observation.ExecutionClosure != nil || confirmedCancellation(reply, observation, cancellation) {
		kind = domain.Terminal
	}
	return kind
}

// ObservationFromReply projects a validated, identity-matched wire response into
// dated evidence. The caller owns authorization and immutable binding checks.
func ObservationFromReply(reply protocol.Reply, observation protocol.TaskObservation, cancellation domain.CancellationID, now time.Time) (domain.DelegateObservation, error) {
	kind := observationKind(reply, observation, cancellation)
	cache := domain.DelegateObservation{Kind: kind, ObservedAt: now}
	cache.Resolution, cache.Admission, cache.Liveness, cache.Publication, cache.Verdict = observation.Resolution, observation.Admission, observation.Liveness, observation.Publication, observation.Verdict
	if observation.Admission == "admitted" {
		cache.AdmissionConfirmedAt = now
	}
	cache.Facts = observation.Facts
	if observation.Facts != nil {
		cache.FactsObservedAt = now
	}
	if confirmedCancellation(reply, observation, cancellation) {
		cache.ConfirmedStop = &domain.StopConfirmation{Cancellation: cancellation}
	}
	if kind != domain.Terminal {
		cache.ClosurePending = domain.ClosurePending(observation.ExecutionClosurePending)
	}
	if observation.ExecutionClosure != nil {
		digest, err := decodeDigest(observation.ExecutionClosure.ReferenceSHA256)
		if err != nil {
			return cache, err
		}
		cache.Closure = &domain.ClosureEvidence{Kind: domain.ClosureKind(observation.ExecutionClosure.Kind), Reference: digest}
	}
	if observation.Task.SpecSHA256 != "" {
		digest, err := decodeDigest(observation.Task.SpecSHA256)
		if err != nil {
			return cache, err
		}
		cache.SpecDigest = digest
	}
	if observation.Result != nil {
		digest, err := decodeDigest(observation.Result.SHA256)
		if err != nil {
			return cache, err
		}
		cache.Result = &domain.ResultDescriptor{Digest: digest, Bytes: observation.Result.Length}
	}
	return cache, nil
}

func confirmedCancellation(reply protocol.Reply, observation protocol.TaskObservation, cancellation domain.CancellationID) bool {
	return reply.Operation == protocol.Cancel && observation.Resolution == "existing" && cancellation.Validate() == nil && observation.Stop != nil && observation.Stop.RequestID == string(cancellation) && observation.Stop.Requested && observation.Stop.Terminated
}

func observationMatches(o protocol.TaskObservation, c domain.Correlation) bool {
	task := o.Task
	if task.TaskID != string(c.Task) || task.Context.Root != string(c.Context.Root) || task.Context.Project != string(c.Context.Project) {
		return false
	}
	route, err := protocol.TaskRouteFromDomain(c.Route)
	if err != nil || task.Route != route {
		return false
	}
	origin, err := protocol.OriginFromCorrelation(c)
	if err != nil || task.Origin != origin {
		return false
	}
	if o.Resolution != "existing" {
		return true
	}
	brief, err := decodeDigest(o.BriefSHA256)
	return err == nil && domain.RequestedBriefMatches(c, brief)
}

func decodeDigest(value string) (domain.Digest, error) {
	var digest domain.Digest
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(digest) {
		return digest, domain.Reject(domain.EvidenceInvalid)
	}
	copy(digest[:], decoded)
	return digest, nil
}
