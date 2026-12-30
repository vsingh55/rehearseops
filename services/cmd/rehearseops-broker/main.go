// rehearseops-broker is a Virtax HostService that enforces fork-safe identity
// and secret isolation using the worker's Hosted.WhoIs RPC over --worker=.
//
// Ephemeral shadow clones (carrying rehearseops.ephemeral=true or
// rehearseops.managed=true) are denied production secret leases with HTTP 403
// (EPHEMERAL_CLONE_DENIED), while authorized production machines receive a
// short-lived HMAC-SHA256 lease token.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vsingh55/rehearseops/services/internal/wire"
	"golang.org/x/net/http2"
)

var errNoSuchCaller = errors.New("no such caller")

type brokerConfig struct {
	LabelPrefix string `json:"label_prefix"`
	RoleLabel   string `json:"role_label"`
	AllowedRole string `json:"allowed_role"`
	LeaseTTLS   int    `json:"lease_ttl_s"`
	Port        int    `json:"port"`
}

func defaultConfig() brokerConfig {
	return brokerConfig{
		LabelPrefix: "rehearseops",
		RoleLabel:   "role",
		AllowedRole: "prod",
		LeaseTTLS:   300,
		Port:        80,
	}
}

type whoIsResolver interface {
	WhoIs(ctx context.Context, remoteIP string) (wire.Placed, error)
}

type unixHostedClient struct {
	socketPath string
	client     *http.Client
}

func newUnixHostedClient(socketPath string) *unixHostedClient {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &unixHostedClient{
		socketPath: socketPath,
		client:     &http.Client{Transport: tr, Timeout: 5 * time.Second},
	}
}

func (u *unixHostedClient) WhoIs(ctx context.Context, remoteIP string) (wire.Placed, error) {
	body := wire.FrameGRPC(wire.EncodeWhoIsRequest(remoteIP))
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"http://localhost/virtax.cluster.Hosted/WhoIs",
		bytes.NewReader(body),
	)
	if err != nil {
		return wire.Placed{}, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := u.client.Do(req)
	if err != nil {
		return wire.Placed{}, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return wire.Placed{}, err
	}
	// gRPC status may be in trailers OR headers (trailers-only error response).
	grpcStatus := resp.Trailer.Get("Grpc-Status")
	if grpcStatus == "" {
		grpcStatus = resp.Header.Get("Grpc-Status")
	}
	if grpcStatus == "5" {
		return wire.Placed{}, errNoSuchCaller
	}
	if grpcStatus != "" && grpcStatus != "0" {
		msg := resp.Trailer.Get("Grpc-Message")
		if msg == "" {
			msg = resp.Header.Get("Grpc-Message")
		}
		return wire.Placed{}, fmt.Errorf("hosted.WhoIs grpc-status=%s msg=%s", grpcStatus, msg)
	}
	if len(raw) == 0 {
		return wire.Placed{}, errNoSuchCaller
	}
	frame, err := wire.ReadGRPCFrame(bytes.NewReader(raw))
	if err != nil {
		return wire.Placed{}, err
	}
	return wire.DecodePlaced(frame)
}

type broker struct {
	cfg        brokerConfig
	resolver   whoIsResolver
	signingKey []byte
}

func newBroker(cfg brokerConfig, resolver whoIsResolver, signingKey []byte) *broker {
	if cfg.LabelPrefix == "" {
		cfg.LabelPrefix = "rehearseops"
	}
	if cfg.LeaseTTLS <= 0 {
		cfg.LeaseTTLS = 300
	}
	return &broker{cfg: cfg, resolver: resolver, signingKey: signingKey}
}

func extractRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	host = strings.TrimPrefix(host, "::ffff:")
	return strings.Trim(host, "[]")
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (b *broker) mintToken(machineID, scope string, expiresAt time.Time) string {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	msg := fmt.Sprintf("%s|%s|%d|%x", machineID, scope, expiresAt.Unix(), nonce)
	mac := hmac.New(sha256.New, b.signingKey)
	_, _ = mac.Write([]byte(msg))
	sig := hex.EncodeToString(mac.Sum(nil))
	if scope == "sandbox" {
		return "sandbox-mock-" + sig[:24]
	}
	return "rxlease_" + sig[:32]
}

func (b *broker) isEphemeralClone(p wire.Placed) bool {
	ephKey := b.cfg.LabelPrefix + ".ephemeral"
	managedKey := b.cfg.LabelPrefix + ".managed"
	return p.Labels[ephKey] == "true" || p.Labels[managedKey] == "true"
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	callerIP := extractRemoteIP(r.RemoteAddr)
	switch r.URL.Path {
	case "/health":
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "rehearseops-broker"})
		return

	case "/whoami":
		placed, err := b.resolver.WhoIs(r.Context(), callerIP)
		if errors.Is(err, errNoSuchCaller) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error":     "UNKNOWN_CALLER",
				"caller_ip": callerIP,
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error": "WHOIS_ERROR",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"caller_ip":       callerIP,
			"machine_id":      placed.ID,
			"name":            placed.Name,
			"labels":          placed.Labels,
			"ephemeral_clone": b.isEphemeralClone(placed),
		})
		return

	case "/lease":
		placed, err := b.resolver.WhoIs(r.Context(), callerIP)
		if errors.Is(err, errNoSuchCaller) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"allowed":   false,
				"error":     "UNKNOWN_CALLER",
				"caller_ip": callerIP,
				"reason":    "caller IP is not mapped to any machine on this worker",
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"allowed": false,
				"error":   "WHOIS_ERROR",
				"reason":  "fail-closed: worker identity lookup failed",
			})
			return
		}

		mode := r.URL.Query().Get("mode")
		if mode == "sandbox" {
			exp := time.Now().UTC().Add(time.Duration(b.cfg.LeaseTTLS) * time.Second)
			writeJSON(w, http.StatusOK, map[string]any{
				"allowed":    true,
				"scope":      "sandbox",
				"machine_id": placed.ID,
				"name":       placed.Name,
				"token":      b.mintToken(placed.ID, "sandbox", exp),
				"expires_at": exp.Format(time.RFC3339),
			})
			return
		}

		if b.isEphemeralClone(placed) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"allowed":    false,
				"error":      "EPHEMERAL_CLONE_DENIED",
				"machine_id": placed.ID,
				"name":       placed.Name,
				"reason":     "ephemeral clone cannot receive production secret leases",
			})
			return
		}
		if b.cfg.AllowedRole != "" && b.cfg.RoleLabel != "" {
			if placed.Labels[b.cfg.RoleLabel] != b.cfg.AllowedRole {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"allowed":    false,
					"error":      "ROLE_DENIED",
					"machine_id": placed.ID,
					"name":       placed.Name,
					"reason":     fmt.Sprintf("label %s must equal %s", b.cfg.RoleLabel, b.cfg.AllowedRole),
				})
				return
			}
		}

		exp := time.Now().UTC().Add(time.Duration(b.cfg.LeaseTTLS) * time.Second)
		writeJSON(w, http.StatusOK, map[string]any{
			"allowed":    true,
			"scope":      "prod",
			"machine_id": placed.ID,
			"name":       placed.Name,
			"token":      b.mintToken(placed.ID, "prod", exp),
			"expires_at": exp.Format(time.RFC3339),
		})
		return

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func parseFlags(args []string) (listen, configPath, workerSock string, err error) {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--listen="):
			listen = strings.TrimPrefix(a, "--listen=")
		case strings.HasPrefix(a, "--config="):
			configPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "--worker="):
			workerSock = strings.TrimPrefix(a, "--worker=")
		}
	}
	if listen == "" || workerSock == "" {
		return "", "", "", errors.New("required flags: --listen=<ip> --worker=<socket> [--config=<path>]")
	}
	return listen, configPath, workerSock, nil
}

func main() {
	listen, configPath, workerSock, err := parseFlags(os.Args[1:])
	if err != nil {
		log.Fatalf("rehearseops-broker: %v", err)
	}
	cfg := defaultConfig()
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			log.Fatalf("rehearseops-broker: read config: %v", err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed != "" && trimmed != "null" {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				log.Fatalf("rehearseops-broker: parse config: %v", err)
			}
		}
	}
	if cfg.Port <= 0 {
		cfg.Port = 80
	}

	var signingKey []byte
	if envKey := os.Getenv("BROKER_SIGNING_KEY"); envKey != "" {
		signingKey = []byte(envKey)
	} else {
		signingKey = make([]byte, 32)
		if _, err := rand.Read(signingKey); err != nil {
			log.Fatalf("rehearseops-broker: generate signing key: %v", err)
		}
		log.Printf("rehearseops-broker: generated ephemeral in-memory signing key")
	}

	addr := net.JoinHostPort(listen, fmt.Sprintf("%d", cfg.Port))
	if strings.Contains(listen, ":") && !strings.HasPrefix(listen, "[") {
		addr = listen
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           newBroker(cfg, newUnixHostedClient(workerSock), signingKey),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("rehearseops-broker listening on %s (worker=%s, allowed_role=%s)", addr, workerSock, cfg.AllowedRole)
	log.Fatal(srv.ListenAndServe())
}
