package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestRoutingCapacityReasonIsClosedAndPreservesPolicyError(t *testing.T) {
	for _, reason := range []string{"routing_ordinary_permits_full", "routing_protected_permits_full", "routing_ordinary_scans_full", "routing_protected_scans_full", "routing_device_scans_full", strings.Repeat("private-fixture", 100)} {
		err := RejectRoutingCapacity(reason)
		var policy *Error
		if !errors.As(err, &policy) || policy.Code != ResourceLimit || err.Error() != "resource_limit" {
			t.Fatal("routing fact changed policy identity or safe text")
		}
		if strings.HasPrefix(reason, "routing_") {
			if policy.RoutingCapacityReason() != reason {
				t.Fatal("closed owner fact lost")
			}
		} else if policy.RoutingCapacityReason() != "" {
			t.Fatal("arbitrary reason crossed owner boundary")
		}
	}
}
