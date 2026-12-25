package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/rochael/RocNav/internal/auth"
	"github.com/rochael/RocNav/internal/database"
	"github.com/rochael/RocNav/internal/models"
)

const totpTestPassword = "password123"

func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func checkTOTPStatus(t *testing.T, app *App, token, secret string) {
	t.Helper()
	resp := performJSONRequest(t, app.Router, http.MethodGet, "/api/auth/totp", nil, token)
	status := decodeJSONResponse[map[string]any](t, resp)
	if resp.Code != http.StatusOK || len(status) != 2 || status["enabled"] != (secret != "") || status["password_enabled"] != true {
		t.Error("GET /api/auth/totp must return only the two status flags")
	}
	me := performJSONRequest(t, app.Router, http.MethodGet, "/api/auth/me", nil, token)
	if me.Code != http.StatusOK || decodeJSONResponse[authMeTestResponse](t, me).User == nil {
		t.Fatal("expected an authenticated profile")
	}
	for _, value := range []string{secret, "otpauth://", `"secret"`, `"url"`, `"qr_code"`, `"totp_secret"`, `"totp_url"`} {
		if value != "" && strings.Contains(me.Body.String(), value) {
			t.Fatal("GET /api/auth/me exposed TOTP setup data")
		}
	}
}

func requestTOTPSecret(t *testing.T, app *App, token, code string) string {
	t.Helper()
	resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/reset", map[string]string{
		"password": totpTestPassword, "otp": code,
	}, token)
	if resp.Code != http.StatusOK {
		t.Fatalf("start reset: HTTP %d", resp.Code)
	}
	if resp.Header().Get("Cache-Control") != "no-store" {
		t.Error("TOTP enrollment response may be cached")
	}
	info := decodeJSONResponse[struct {
		Secret string `json:"secret"`
		URL    string `json:"url"`
		QRCode string `json:"qr_code"`
	}](t, resp)
	if info.Secret == "" || !strings.Contains(info.URL, "secret="+info.Secret) ||
		!strings.HasPrefix(info.QRCode, "data:image/png;base64,iVBORw0KGgo") {
		t.Fatal("expected pending TOTP secret, matching URL and inline PNG")
	}
	return info.Secret
}

func TestTOTPReset(t *testing.T) {
	app := newTestApp(t)
	register := func(email string) authSessionTestResponse {
		t.Helper()
		resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/register", map[string]string{
			"email": email, "password": totpTestPassword,
		}, "")
		user := decodeJSONResponse[authSessionTestResponse](t, resp)
		if resp.Code != http.StatusOK || user.TOTPSecret == "" || user.TOTPURL == "" {
			t.Fatal("expected registration to return initial TOTP setup data")
		}
		if resp.Header().Get("Cache-Control") != "no-store" || !strings.Contains(resp.Body.String(), "data:image/png;base64,") {
			t.Fatal("expected uncached registration with an inline QR code")
		}
		return user
	}
	user, other := register("totp@example.com"), register("other@example.com")
	checkCurrent := func(id uint, secret string) {
		t.Helper()
		var stored models.User
		if err := app.DB.First(&stored, id).Error; err != nil || stored.TOTPSecret != secret {
			t.Fatalf("unexpected active TOTP secret for user %d", id)
		}
	}
	checkTOTPStatus(t, app, user.Token, user.TOTPSecret)
	rejectReset := func(code string) {
		t.Helper()
		resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/reset", map[string]string{
			"password": totpTestPassword, "otp": code,
		}, user.Token)
		if resp.Code < 400 || resp.Code >= 500 || resp.Code == http.StatusTooManyRequests {
			t.Fatalf("expected missing or reused OTP to be rejected, got HTTP %d", resp.Code)
		}
	}
	rejectReset("")
	oldCode := totpCode(t, user.TOTPSecret)
	pending := requestTOTPSecret(t, app, user.Token, oldCode)
	if pending == user.TOTPSecret {
		t.Fatal("reset returned the active TOTP secret")
	}
	rejectReset(oldCode)
	checkCurrent(user.User.ID, user.TOTPSecret)
	confirm := func(token, code string) *httptest.ResponseRecorder {
		return performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/confirm", map[string]string{
			"secret": pending, "otp": code,
		}, token)
	}
	newCode := totpCode(t, pending)
	if status := confirm(other.Token, newCode).Code; status < 400 || status >= 500 {
		t.Fatalf("cross-account confirmation: HTTP %d", status)
	}
	checkCurrent(other.User.ID, other.TOTPSecret)
	if status := confirm(user.Token, "invalid").Code; status < 400 || status >= 500 {
		t.Fatalf("invalid OTP: HTTP %d", status)
	}
	checkCurrent(user.User.ID, user.TOTPSecret)
	resp := confirm(user.Token, newCode)
	if resp.Code != http.StatusOK {
		t.Fatalf("confirm reset: HTTP %d", resp.Code)
	}
	checkCurrent(user.User.ID, pending)
	token := decodeJSONResponse[authSessionTestResponse](t, resp).Token
	if token == "" || token == user.Token || !strings.HasPrefix(resp.Header().Get("Set-Cookie"), "nav_token="+token+";") {
		t.Fatal("confirmation must rotate the session token and cookie")
	}
	checkTOTPStatus(t, app, token, pending)
	if stale := performJSONRequest(t, app.Router, http.MethodGet, "/api/auth/totp", nil, user.Token); stale.Code != http.StatusUnauthorized {
		t.Fatal("previous session still usable after reset")
	}
	if status := confirm(token, newCode).Code; status < 400 || status >= 500 {
		t.Fatalf("replayed confirmation: HTTP %d", status)
	}
	// The two secrets can occasionally generate overlapping codes.
	codes := []string{newCode}
	if !totp.Validate(oldCode, pending) {
		codes = append(codes, oldCode)
	}
	for _, code := range codes {
		login := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/login", map[string]string{
			"email": user.User.Email, "password": totpTestPassword, "otp": code,
		}, "")
		if login.Code != http.StatusUnauthorized {
			t.Fatalf("old or consumed OTP at login: HTTP %d", login.Code)
		}
	}
}

func TestTOTPFirstSetupRequiresPasswordAndConfirmation(t *testing.T) {
	app := newTestApp(t)
	const email = "admin@example.com"
	database.SeedAdmin(app.DB, email, totpTestPassword, auth.HashPassword)
	credentials := map[string]string{"email": email, "password": totpTestPassword}
	login := func() *httptest.ResponseRecorder {
		return performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/login", credentials, "")
	}
	token := decodeJSONResponse[authSessionTestResponse](t, login()).Token
	checkTOTPStatus(t, app, token, "")
	for _, path := range []string{"/api/auth/totp/reset", "/api/auth/totp/confirm"} {
		if resp := performJSONRequest(t, app.Router, http.MethodPost, path, credentials, ""); resp.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous %s: HTTP %d", path, resp.Code)
		}
	}
	wrong := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/reset", map[string]string{"password": "wrong"}, token)
	if wrong.Code < 400 || wrong.Code >= 500 {
		t.Fatalf("incorrect password: HTTP %d", wrong.Code)
	}
	first := requestTOTPSecret(t, app, token, "")
	pending := requestTOTPSecret(t, app, token, "")
	confirm := func(secret string) int {
		return performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/confirm", map[string]string{
			"secret": secret, "otp": totpCode(t, secret),
		}, token).Code
	}
	if status := confirm(first); status < 400 || status >= 500 {
		t.Fatalf("superseded secret confirmation: HTTP %d", status)
	}
	if login().Code != http.StatusOK {
		t.Fatal("first setup must keep password login working until confirmation")
	}
	if confirm(pending) != http.StatusOK || login().Code != http.StatusUnauthorized {
		t.Fatal("first setup must require TOTP after confirmation")
	}
}

func TestTOTPResetExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		app := newTestApp(t)
		db, err := app.DB.DB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		user := registerSessionUser(t, app)
		pending := requestTOTPSecret(t, app, user.Token, totpCode(t, user.TOTPSecret))
		time.Sleep(10 * time.Minute)
		resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/totp/confirm", map[string]string{
			"secret": pending, "otp": totpCode(t, pending),
		}, user.Token)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("expired binding: HTTP %d", resp.Code)
		}
		checkTOTPStatus(t, app, user.Token, user.TOTPSecret)
	})
}
