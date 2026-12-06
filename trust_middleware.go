// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type trustHTTPContextKey struct{}

// TrustHTTPMiddleware makes the incoming HTTP request available to Checkpoint
// on this context. Apply it only to routes that use Actor Trust.
func TrustHTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), trustHTTPContextKey{}, r)))
	})
}

// ExtractMCPTrustRequest returns observational facts for an MCP checkpoint.
func ExtractMCPTrustRequest(r *http.Request, opts ...TrustRequestOptions) TrustCheckpointInput {
	input := ExtractTrustRequest(r, opts...)
	input.Surface = TrustSurfaceMCP
	return input
}

// DetectCLIStartedBy estimates how a CLI was launched using local signals.
func DetectCLIStartedBy() string {
	for _, key := range []string{"CLAUDECODE", "CODEX_THREAD_ID", "CURSOR_AGENT"} {
		if os.Getenv(key) != "" {
			return "agent"
		}
	}
	if ci := os.Getenv("CI"); ci != "" && !strings.EqualFold(ci, "false") && ci != "0" {
		return "ci"
	}
	if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "" {
		return "terminal"
	}
	return "script"
}

// CLIMachineID returns a locally persisted random installation identifier.
// An empty result means that the local configuration directory was unavailable.
func CLIMachineID() string {
	config, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	path := filepath.Join(config, "agentrail", "trust-machine-id")
	if stored, err := os.ReadFile(path); err == nil && cliMachineID.Match(stored) {
		return string(stored)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return ""
	}
	var entropy [32]byte
	rand.Read(entropy[:])
	id := hex.EncodeToString(entropy[:])
	temp, err := os.CreateTemp(filepath.Dir(path), ".trust-machine-id-*")
	if err != nil {
		return ""
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.WriteString(id)
	closeErr := temp.Close()
	if writeErr != nil || closeErr != nil {
		return ""
	}
	if err := os.Link(temp.Name(), path); err == nil {
		return id
	}
	if stored, err := os.ReadFile(path); err == nil && cliMachineID.Match(stored) {
		return string(stored)
	}
	return ""
}
