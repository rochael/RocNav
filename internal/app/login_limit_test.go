package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rochael/RocNav/internal/auth"
	"github.com/rochael/RocNav/internal/database"
)

func TestLoginLimitsOTPFailuresAcrossIPs(t *testing.T) {
	app := newTestApp(t)
	payload := map[string]string{"email": "otp@example.test", "password": "password123"}
	resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/register", payload, "")
	if resp.Code != http.StatusOK {
		t.Fatalf("register returned HTTP %d", resp.Code)
	}
	// Simultaneous requests for the same account must share the five attempts.
	responses := make(chan *httptest.ResponseRecorder, 8)
	for i := 0; i < cap(responses); i++ {
		go func() {
			email := "otp@example.test"
			if i%2 == 0 {
				email = " OTP@Example.Test "
			}
			body := fmt.Sprintf(`{"email":%q,"password":"password123","otp":"invalid"}`, email)
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i+1)
			resp := httptest.NewRecorder()
			app.Router.ServeHTTP(resp, req)
			responses <- resp
		}()
	}
	counts := make(map[int]int)
	for i := 0; i < cap(responses); i++ {
		resp := <-responses
		counts[resp.Code]++
		if resp.Code == http.StatusTooManyRequests && resp.Header().Get("Retry-After") == "" {
			t.Error("missing Retry-After on throttled login")
		}
	}
	if counts[http.StatusUnauthorized] != 5 || counts[http.StatusTooManyRequests] != 3 {
		t.Fatalf("expected 5 rejected and 3 throttled logins, got %v", counts)
	}
}

func TestLoginLimitsResetOnSuccess(t *testing.T) {
	app := newTestApp(t)
	const email, password = "admin@example.test", "password123"
	database.SeedAdmin(app.DB, email, password, auth.HashPassword)
	login := func(password string, want int) {
		t.Helper()
		body := map[string]string{"email": email, "password": password}
		resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/login", body, "")
		if resp.Code != want {
			t.Fatalf("login: got %d, want %d", resp.Code, want)
		}
	}
	for range 4 {
		login("incorrect", http.StatusUnauthorized)
	}
	login(password, http.StatusOK)
	for range 5 {
		login("incorrect", http.StatusUnauthorized)
	}
	login(password, http.StatusTooManyRequests)
}

func TestLoginLimitsPeerIPDespiteForwardingHeaders(t *testing.T) {
	app := newTestApp(t)
	for i := 1; i <= 31; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader("{"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", i))
		resp := httptest.NewRecorder()
		app.Router.ServeHTTP(resp, req)
		want := http.StatusBadRequest
		if i == 31 {
			want = http.StatusTooManyRequests
		}
		if resp.Code != want {
			t.Fatalf("attempt %d: got %d, want %d", i, resp.Code, want)
		}
	}
}

func TestLoginLimitsExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := newRateLimiter()
		reserve := func() time.Duration {
			return limits.reserve("account", 5, 15*time.Minute, 15*time.Minute)
		}
		limits.reserve("inactive", 5, time.Minute, 0)
		for range 4 {
			reserve()
		}
		time.Sleep(10 * time.Minute)
		if reserve() != 0 {
			t.Fatal("fifth attempt should reach the login handler")
		}
		time.Sleep(14 * time.Minute)
		if wait := reserve(); wait != time.Minute {
			t.Fatalf("lockout should last 15 minutes after the fifth failure, got %v remaining", wait)
		}
		time.Sleep(time.Minute)
		if reserve() != 0 {
			t.Fatal("blocked attempts must not prolong the lockout")
		}
		if _, ok := limits.store["inactive"]; ok {
			t.Fatal("inactive key was not reclaimed")
		}
	})
}

func TestLoginLimitsSeparateClientsBehindTrustedProxy(t *testing.T) {
	cfg := newTestApp(t).Config
	cfg.TrustedProxies = []string{"192.0.2.1"}
	app := NewWithConfig(cfg)
	for i := 1; i <= 31; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader("{"))
		req.RemoteAddr = "192.0.2.1:80"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		resp := httptest.NewRecorder()
		app.Router.ServeHTTP(resp, req)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("separate clients behind one trusted proxy shared a quota: HTTP %d", resp.Code)
		}
	}
}
