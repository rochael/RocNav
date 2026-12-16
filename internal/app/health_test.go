package app

import (
	"net/http"
	"testing"
)

func TestHealthWithoutAuth(t *testing.T) {
	app := newTestApp(t)
	resp := performJSONRequest(t, app.Router, http.MethodGet, "/api/health", nil, "")
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	payload := decodeJSONResponse[map[string]string](t, resp)
	if payload["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", payload)
	}
}
