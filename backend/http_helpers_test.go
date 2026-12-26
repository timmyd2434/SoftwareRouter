package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSON(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}

	t.Run("valid single object", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"router"}`))
		rec := httptest.NewRecorder()
		var p payload
		if !decodeJSON(rec, req, &p) {
			t.Fatalf("expected success, got %d %s", rec.Code, rec.Body.String())
		}
		if p.Name != "router" {
			t.Fatalf("expected router, got %q", p.Name)
		}
	})

	t.Run("rejects trailing JSON token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"a"}{"name":"b"}`))
		rec := httptest.NewRecorder()
		var p payload
		if decodeJSON(rec, req, &p) {
			t.Fatal("expected trailing token rejection")
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("strict rejects unknown field", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"a","extra":1}`))
		rec := httptest.NewRecorder()
		var p payload
		if decodeJSONStrict(rec, req, &p) {
			t.Fatal("expected unknown field rejection")
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("max bytes returns 413", func(t *testing.T) {
		big := `{"name":"` + strings.Repeat("a", 64) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(big))
		rec := httptest.NewRecorder()
		req.Body = http.MaxBytesReader(rec, req.Body, 16)
		var p payload
		if decodeJSON(rec, req, &p) {
			t.Fatal("expected max bytes rejection")
		}
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
	})
}

func TestWriteJSONStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSONStatus(rec, http.StatusCreated, map[string]string{"ok": "yes"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected application/json, got %q", ct)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got["ok"] != "yes" {
		t.Fatalf("unexpected payload: %+v", got)
	}
}
