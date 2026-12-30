package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vsingh55/rehearseops/services/internal/wire"
)

type fakeResolver struct {
	byIP map[string]wire.Placed
}

func (f fakeResolver) WhoIs(_ context.Context, ip string) (wire.Placed, error) {
	if p, ok := f.byIP[ip]; ok {
		return p, nil
	}
	return wire.Placed{}, errNoSuchCaller
}

func TestBrokerDeniesEphemeralCloneAndAllowsProd(t *testing.T) {
	resolver := fakeResolver{
		byIP: map[string]wire.Placed{
			"10.64.0.2": {ID: "mch_prod", Name: "demo-prod", Labels: map[string]string{"role": "prod"}},
			"10.64.0.9": {
				ID:     "mch_clone",
				Name:   "shadow-clone",
				Labels: map[string]string{"role": "prod", "rehearseops.ephemeral": "true"},
			},
			"10.64.0.7": {ID: "mch_other", Name: "other", Labels: map[string]string{"role": "staging"}},
		},
	}
	b := newBroker(defaultConfig(), resolver, []byte("test-signing-key-not-real"))

	cases := []struct {
		name       string
		remoteAddr string
		path       string
		wantCode   int
		wantErr    string
		wantScope  string
	}{
		{"prod allowed", "10.64.0.2:41234", "/lease", http.StatusOK, "", "prod"},
		{"clone denied", "10.64.0.9:41235", "/lease", http.StatusForbidden, "EPHEMERAL_CLONE_DENIED", ""},
		{"clone sandbox ok", "10.64.0.9:41236", "/lease?mode=sandbox", http.StatusOK, "", "sandbox"},
		{"wrong role denied", "10.64.0.7:41237", "/lease", http.StatusForbidden, "ROLE_DENIED", ""},
		{"unknown caller denied", "10.64.0.99:41238", "/lease", http.StatusForbidden, "UNKNOWN_CALLER", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remoteAddr
			rec := httptest.NewRecorder()
			b.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if tc.wantErr != "" && body["error"] != tc.wantErr {
				t.Fatalf("error=%v want=%s", body["error"], tc.wantErr)
			}
			if tc.wantScope != "" && body["scope"] != tc.wantScope {
				t.Fatalf("scope=%v want=%s", body["scope"], tc.wantScope)
			}
		})
	}
}
