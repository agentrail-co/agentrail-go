// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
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

// CLIMachineID derives a namespace-specific identifier from a local secret.
// An empty result means that the namespace or local secret was unavailable.
func CLIMachineID(namespace string) string {
	if namespace == "" {
		return ""
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return cliMachineIDForPath(filepath.Join(config, "agentrail", "trust-machine-secret"), namespace)
}

var cliMachineSecretMu sync.Mutex

func cliMachineIDForPath(path, namespace string) string {
	cliMachineSecretMu.Lock()
	defer cliMachineSecretMu.Unlock()
	secret := loadCLIMachineSecret(path)
	if secret == nil {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(namespace))
	return hex.EncodeToString(mac.Sum(nil))
}

func loadCLIMachineSecret(path string) []byte {
	stored, err := os.ReadFile(path)
	if err == nil {
		if len(stored) == sha256.Size {
			return stored
		}
		return nil
	}
	if !os.IsNotExist(err) || os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return nil
	}
	secret := make([]byte, sha256.Size)
	rand.Read(secret)
	temp, err := os.CreateTemp(filepath.Dir(path), ".trust-machine-secret-*")
	if err != nil {
		return nil
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(secret)
	closeErr := temp.Close()
	if writeErr != nil || closeErr != nil {
		return nil
	}
	linkErr := os.Link(temp.Name(), path)
	if linkErr == nil {
		return secret
	}
	if stored, err := os.ReadFile(path); err == nil && len(stored) == sha256.Size {
		return stored
	}
	if (errors.Is(linkErr, syscall.ENOTSUP) || errors.Is(linkErr, syscall.ENOSYS) || errors.Is(linkErr, syscall.EPERM)) &&
		os.Rename(temp.Name(), path) == nil {
		return secret
	}
	return nil
}
