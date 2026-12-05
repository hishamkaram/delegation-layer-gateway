package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestDispatchV2CommitsDefaultPolicyAndBytePath(t *testing.T) {
	options := ExecutionOptions{Native: NativeOptions{Version: 2, Provider: "native", Model: Selection{Kind: NativeDefault}, Effort: Selection{Kind: NativeDefault}, Budget: "unlimited", DefaultPolicy: "gateway-v2"}}
	selector := RequestSelector{ScopeID: DeviceFilesystemScope, Version: 2, AbsolutePathBase64: "L3RtcC//", AccessRevision: 7}
	const preimage = `{"Version":2,"Device":"device","Selection":{"scope_id":"device-filesystem","version":2,"absolute_path_base64":"L3RtcC//","access_revision":7},"Options":{"version":2,"provider":"native","model":{"Kind":"native_default","Value":""},"effort":{"Kind":"native_default","Value":""},"budget":"unlimited","default_policy":"gateway-v2"},"Brief":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]}`
	got, err := DispatchInputDigestV2("device", selector, options, sequentialDigest())
	if err != nil || got != sha256.Sum256([]byte(preimage)) {
		t.Fatal("new dispatch preimage lost policy, selector bytes or revision", err)
	}
	explicit := options
	explicit.Native.Permission = "read-only"
	narrow, err := DispatchInputDigestV2("device", selector, explicit, sequentialDigest())
	if err != nil || narrow == got {
		t.Fatal("explicit permission disappeared from commitment", err)
	}
	if _, err = DispatchInputDigestV1("device", selector, options, sequentialDigest()); err == nil {
		t.Fatal("new default policy entered historical input encoding")
	}
}

func TestParityBindingRetainsExactDeviceIdentity(t *testing.T) {
	c, request := intentFixture(t, RequestKindDispatch)
	c.RequestVersion = NativeParityRequestVersion
	c.Route = OperationRoute{Version: 2, RequestID: c.Route.RequestID, InputFormat: DispatchInputV2, ScopeID: DeviceFilesystemScope, AbsolutePathBase64: base64.StdEncoding.EncodeToString([]byte("/tmp/\xff/../cwd")), AccessRevision: 8, DevicePath: DevicePathConstraint{Version: 1}}
	request.Native.Version, request.Native.DefaultPolicy = 2, "gateway-v2"
	var err error
	c.Route.InputDigest, err = DispatchInputDigestV2(c.Destination.Device, c.Route.Selector(), request.Options(), c.BriefDigest)
	if err != nil {
		t.Fatal(err)
	}
	c.RequestDigest, err = RequestDigest(c, request)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := BuildOriginBinding(c)
	if err != nil || !strings.Contains(binding, `"v":5`) || !strings.Contains(binding, `"device_path":{"version":1}`) || !strings.Contains(binding, `"access_revision":8`) {
		t.Fatal("new binding omitted explicit scope identity", err)
	}
	parsed, err := ParseOriginBinding(binding)
	if err != nil || parsed != c {
		t.Fatal("canonical new binding did not preserve immutable identity", err)
	}
	changed := strings.Replace(binding, `"access_revision":8`, `"access_revision":9`, 1)
	other, err := ParseOriginBinding(changed)
	if err != nil || other.RequestDigest == c.RequestDigest {
		t.Fatal("policy revision did not change operation identity", err)
	}
	if _, err = RequestDigest(other, request); err == nil {
		t.Fatal("changed route accepted original requested selector preimage")
	}
}

func TestInteractiveV2IsCommittedAndCannotEnterHistoricalIntent(t *testing.T) {
	options := ExecutionOptions{Native: NativeOptions{Version: 2, Provider: "native", Model: Selection{Kind: NativeDefault}, Effort: Selection{Kind: NativeDefault}, DefaultPolicy: "gateway-v2"}}
	selector := RequestSelector{ScopeID: DeviceFilesystemScope, Version: 2, AbsolutePath: "/cwd", AccessRevision: 1}
	ordinary, err := DispatchInputDigestV2("device", selector, options, sequentialDigest())
	if err != nil {
		t.Fatal(err)
	}
	options.Native.Interactive = true
	interactive, err := DispatchInputDigestV2("device", selector, options, sequentialDigest())
	if err != nil || interactive == ordinary {
		t.Fatal("interactive bit was not committed", err)
	}
	const preimage = `{"Version":2,"Device":"device","Selection":{"scope_id":"device-filesystem","version":2,"absolute_path":"/cwd","access_revision":1},"Options":{"version":2,"provider":"native","model":{"Kind":"native_default","Value":""},"effort":{"Kind":"native_default","Value":""},"default_policy":"gateway-v2","interactive":true},"Brief":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]}`
	if interactive != sha256.Sum256([]byte(preimage)) {
		t.Fatal("interactive preimage differs from frozen v2 contract")
	}
	options.Native.Version = 1
	options.Native.DefaultPolicy = ""
	if options.Native.Validate() == nil {
		t.Fatal("legacy options accepted new intent")
	}
	if _, err = DispatchInputDigestV1("device", RequestSelector{ScopeID: "workspace", RelativePath: "."}, options, sequentialDigest()); err == nil {
		t.Fatal("historical digest dropped true interactive intent")
	}
}
