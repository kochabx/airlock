package protocol

import (
	"encoding/json/v2"
	"net/http"
)

// WriteJSON sends a JSON response with the given HTTP status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}
