package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
)

// writeJSON safely encodes data as JSON with status 200 and Content-Type header.
func writeJSON(w http.ResponseWriter, data interface{}) {
	writeJSONStatus(w, http.StatusOK, data)
}

// writeJSONStatus sets Content-Type, writes status, and safely encodes JSON.
func writeJSONStatus(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("ERROR: Failed to encode JSON response: %v", err)
	}
}

// decodeJSON decodes a single JSON object from r.Body into dst.
// Returns false after writing a sanitized 400 or 413 JSON error response.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	return decodeJSONWithOptions(w, r, dst, false)
}

// decodeJSONStrict behaves like decodeJSON and also rejects unknown JSON fields.
func decodeJSONStrict(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	return decodeJSONWithOptions(w, r, dst, true)
}

func decodeJSONWithOptions(w http.ResponseWriter, r *http.Request, dst interface{}, disallowUnknown bool) bool {
	if r.Body == nil {
		respondInvalidRequest(w, "Request body is required")
		return false
	}

	dec := json.NewDecoder(r.Body)
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}

	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			respondWithError(w, ErrGenericInvalidRequest, "Request body too large", http.StatusRequestEntityTooLarge, err)
			return false
		}
		respondInvalidRequest(w, "Invalid JSON request body")
		return false
	}

	// Reject trailing tokens after the first JSON value.
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		respondInvalidRequest(w, "Request body must contain a single JSON object")
		return false
	}

	return true
}
