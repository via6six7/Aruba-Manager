package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type apiError struct {
	Error   string `json:"error"`
	Details string `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAPIError(w http.ResponseWriter, status int, err error) {
	message := "request failed"
	details := ""
	if err != nil {
		message = err.Error()
		var public interface{ PublicMessage() string }
		if errors.As(err, &public) {
			message = public.PublicMessage()
		}
	}
	writeJSON(w, status, apiError{Error: message, Details: details})
}

func decodeJSON(r *http.Request, value interface{}) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("request body is required")
		}
		return fmt.Errorf("invalid request: %w", err)
	}
	var extra interface{}
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("request must contain one JSON object")
	}
	return nil
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeAPIError(w, http.StatusMethodNotAllowed, fmt.Errorf("%s required", method))
		return false
	}
	return true
}

func normalizeFingerprintLoose(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, ":", "")
	value = strings.ReplaceAll(value, " ", "")
	return value
}

func normalizeFingerprint(value string) (string, error) {
	value = normalizeFingerprintLoose(value)
	if len(value) != 64 {
		return "", fmt.Errorf("SHA-256 fingerprint must contain 64 hexadecimal characters")
	}
	for _, r := range value {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", fmt.Errorf("SHA-256 fingerprint contains a non-hexadecimal character")
		}
	}
	return value, nil
}
