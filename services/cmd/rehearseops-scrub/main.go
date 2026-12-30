// rehearseops-scrub is a Virtax GuestService implementing virtax.init.Guest
// over the Unix socket path passed as the final command argument.
//
// When Virtax starts a clone from a Point, virtax-init invokes
// Hook(HOOK_AFTER_START_FROM_POINT). rehearseops-scrub immediately deletes any
// inherited parent secret/lease files and writes an atomic JSON scrub receipt
// proving the lifecycle hook executed inside the forked microVM.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vsingh55/rehearseops/services/internal/wire"
	"golang.org/x/net/http2"
)

type scrubConfig struct {
	ScrubPaths  []string `json:"scrub_paths"`
	ReceiptPath string   `json:"receipt_path"`
}

func defaultScrubConfig() scrubConfig {
	return scrubConfig{
		ScrubPaths:  []string{"/run/rehearseops/lease.json"},
		ReceiptPath: "/run/rehearseops/scrub-receipt.json",
	}
}

type scrubReceipt struct {
	Moment        string   `json:"moment"`
	MachineID     string   `json:"machine_id"`
	ScrubbedPaths []string `json:"scrubbed_paths"`
	RemovedPaths  []string `json:"removed_paths"`
	RemovedCount  int      `json:"removed_count"`
	TimestampUTC  string   `json:"timestamp_utc"`
}

type guestHandler struct {
	mu        sync.Mutex
	cfg       scrubConfig
	machineID string
}

func newGuestHandler() *guestHandler {
	return &guestHandler{cfg: defaultScrubConfig()}
}

func (g *guestHandler) applyConfigure(req wire.ConfigureRequest) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cfg := defaultScrubConfig()
	trimmed := strings.TrimSpace(req.Config)
	if trimmed != "" && trimmed != "null" {
		if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
			return err
		}
		if len(cfg.ScrubPaths) == 0 {
			cfg.ScrubPaths = defaultScrubConfig().ScrubPaths
		}
		if cfg.ReceiptPath == "" {
			cfg.ReceiptPath = defaultScrubConfig().ReceiptPath
		}
	}
	g.cfg = cfg
	g.machineID = req.Machine
	return nil
}

func (g *guestHandler) applyHook(moment int32) error {
	if moment != wire.HookAfterStartFromPoint {
		return nil
	}
	g.mu.Lock()
	cfg := g.cfg
	machineID := g.machineID
	g.mu.Unlock()

	removed := make([]string, 0, len(cfg.ScrubPaths))
	for _, p := range cfg.ScrubPaths {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("rehearseops-scrub: warning removing %s: %v", p, err)
		}
	}

	receipt := scrubReceipt{
		Moment:        "after-start-from-point",
		MachineID:     machineID,
		ScrubbedPaths: cfg.ScrubPaths,
		RemovedPaths:  removed,
		RemovedCount:  len(removed),
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(cfg.ReceiptPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := cfg.ReceiptPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, cfg.ReceiptPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	log.Printf("rehearseops-scrub: after-start-from-point scrubbed %d file(s) for %s", len(removed), machineID)
	return nil
}

func writeGRPCResponse(w http.ResponseWriter, payload []byte, status string, message string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	if status == "0" && payload != nil {
		_, _ = w.Write(wire.FrameGRPC(payload))
	}
	w.Header().Set("Grpc-Status", status)
	if message != "" {
		w.Header().Set("Grpc-Message", message)
	}
}

func (g *guestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGRPCResponse(w, nil, "12", "method not allowed")
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
	if err != nil {
		writeGRPCResponse(w, nil, "13", err.Error())
		return
	}
	var msg []byte
	if len(rawBody) >= 5 {
		msg, err = wire.ReadGRPCFrame(strings.NewReader(string(rawBody)))
		if err != nil {
			writeGRPCResponse(w, nil, "3", err.Error())
			return
		}
	}

	switch r.URL.Path {
	case "/virtax.init.Guest/Configure":
		req, err := wire.DecodeConfigureRequest(msg)
		if err != nil {
			writeGRPCResponse(w, nil, "3", err.Error())
			return
		}
		if err := g.applyConfigure(req); err != nil {
			writeGRPCResponse(w, nil, "3", err.Error())
			return
		}
		writeGRPCResponse(w, wire.EncodeConfigureAnswer(true), "0", "")
	case "/virtax.init.Guest/Hook":
		req, err := wire.DecodeHookRequest(msg)
		if err != nil {
			writeGRPCResponse(w, nil, "3", err.Error())
			return
		}
		if err := g.applyHook(req.Moment); err != nil {
			writeGRPCResponse(w, nil, "13", err.Error())
			return
		}
		writeGRPCResponse(w, wire.EncodeHookAnswer(true), "0", "")
	default:
		writeGRPCResponse(w, nil, "12", "unimplemented")
	}
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("rehearseops-scrub: expected Unix socket path as final argument")
	}
	sockPath := os.Args[len(os.Args)-1]
	_ = os.Remove(sockPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		log.Fatalf("rehearseops-scrub: mkdir socket dir: %v", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		log.Fatalf("rehearseops-scrub: listen unix %s: %v", sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()

	handler := newGuestHandler()
	h2s := &http2.Server{}
	log.Printf("rehearseops-scrub serving virtax.init.Guest on %s", sockPath)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go h2s.ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
	}
}
