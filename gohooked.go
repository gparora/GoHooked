// Package gohooked provides a lightweight webhook handler for Go HTTP servers.
package gohooked

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
)

// ErrInvalidSignature is returned when the webhook signature verification fails.
var ErrInvalidSignature = errors.New("invalid webhook signature")

// Handler processes incoming webhooks and dispatches them to registered listeners.
type Handler struct {
	secret    []byte
	listeners map[string][]ListenerFunc
}

// ListenerFunc is the function signature for webhook event listeners.
type ListenerFunc func(event string, payload []byte) error

// New creates a new Handler. Pass a non-empty secret to enable HMAC-SHA256 signature verification.
func New(secret string) *Handler {
	return &Handler{
		secret:    []byte(secret),
		listeners: make(map[string][]ListenerFunc),
	}
}

// On registers a listener for the given event type. Use "*" to match all events.
func (h *Handler) On(event string, fn ListenerFunc) {
	h.listeners[event] = append(h.listeners[event], fn)
}

// ServeHTTP implements http.Handler, allowing Handler to be used directly with net/http.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	if len(h.secret) > 0 {
		sig := r.Header.Get("X-Hub-Signature-256")
		if err := verifySignature(h.secret, body, sig); err != nil {
			http.Error(w, "signature verification failed", http.StatusUnauthorized)
			return
		}
	}

	event := r.Header.Get("X-GitHub-Event")
	if event == "" {
		event = r.Header.Get("X-Event-Type")
	}

	h.dispatch(event, body)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) dispatch(event string, payload []byte) {
	for _, fn := range h.listeners[event] {
		_ = fn(event, payload)
	}
	for _, fn := range h.listeners["*"] {
		_ = fn(event, payload)
	}
}

func verifySignature(secret, body []byte, signature string) error {
	const prefix = "sha256="
	if len(signature) <= len(prefix) {
		return ErrInvalidSignature
	}
	sig, err := hex.DecodeString(signature[len(prefix):])
	if err != nil {
		return ErrInvalidSignature
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return ErrInvalidSignature
	}
	return nil
}
