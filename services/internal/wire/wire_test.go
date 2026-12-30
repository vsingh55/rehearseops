package wire

import (
	"bytes"
	"testing"
)

func TestPlacedRoundtrip(t *testing.T) {
	in := Placed{
		ID:   "mch_0123456789abcdef0123",
		Name: "rehearseops-demo-prod",
		Labels: map[string]string{
			"role":                  "prod",
			"rehearseops.ephemeral": "true",
		},
		Tags: []string{"pinned", "v1"},
	}
	encoded := EncodePlaced(in)
	got, err := DecodePlaced(encoded)
	if err != nil {
		t.Fatalf("DecodePlaced failed: %v", err)
	}
	if got.ID != in.ID || got.Name != in.Name {
		t.Fatalf("id/name mismatch: got %+v want %+v", got, in)
	}
	if got.Labels["role"] != "prod" || got.Labels["rehearseops.ephemeral"] != "true" {
		t.Fatalf("labels mismatch: got %+v", got.Labels)
	}
	if len(got.Tags) != 2 {
		t.Fatalf("tags mismatch: got %+v", got.Tags)
	}
}

func TestConfigureAndHookRoundtrip(t *testing.T) {
	cfgIn := ConfigureRequest{Config: `{"scrub_paths":["/run/test"]}`, Machine: "mch_1", Why: 1}
	cfgGot, err := DecodeConfigureRequest(EncodeConfigureRequest(cfgIn))
	if err != nil || cfgGot != cfgIn {
		t.Fatalf("configure mismatch: got=%+v err=%v", cfgGot, err)
	}
	hookGot, err := DecodeHookRequest(EncodeHookRequest(HookAfterStartFromPoint))
	if err != nil || hookGot.Moment != HookAfterStartFromPoint {
		t.Fatalf("hook mismatch: got=%+v err=%v", hookGot, err)
	}
}

func TestGRPCFrameRoundtrip(t *testing.T) {
	payload := []byte("hello-virtax")
	framed := FrameGRPC(payload)
	got, err := ReadGRPCFrame(bytes.NewReader(framed))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("frame mismatch: got=%q err=%v", got, err)
	}
}
