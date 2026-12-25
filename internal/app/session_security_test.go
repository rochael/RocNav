package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rochael/RocNav/internal/auth"
	"github.com/rochael/RocNav/internal/models"
)

func registerSessionUser(t *testing.T, app *App) authSessionTestResponse {
	t.Helper()
	resp := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/register", map[string]string{
		"email": "session@example.com", "password": totpTestPassword,
	}, "")
	user := decodeJSONResponse[authSessionTestResponse](t, resp)
	if resp.Code != http.StatusOK || user.Token == "" || user.TOTPSecret == "" {
		t.Fatal("registration failed")
	}
	return user
}

func assertSessionRejected(t *testing.T, app *App, token string) {
	t.Helper()
	status := performJSONRequest(t, app.Router, http.MethodGet, "/api/auth/totp", nil, token)
	me := performJSONRequest(t, app.Router, http.MethodGet, "/api/auth/me", nil, token)
	if status.Code != http.StatusUnauthorized || me.Code != http.StatusOK || decodeJSONResponse[authMeTestResponse](t, me).User != nil {
		t.Error("invalidated session still grants access")
	}
}

func TestLoginRejectsInvalidCredentialsAndReplayedTOTP(t *testing.T) {
	app := newTestApp(t)
	user := registerSessionUser(t, app)
	login := func(password, otp string) *httptest.ResponseRecorder {
		return performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/login", map[string]string{
			"email": user.User.Email, "password": password, "otp": otp,
		}, "")
	}
	reject := func(resp *httptest.ResponseRecorder) {
		t.Helper()
		if resp.Code != http.StatusUnauthorized {
			t.Errorf("expected HTTP 401, got %d", resp.Code)
		} else if decodeJSONResponse[map[string]string](t, resp)["error"] != "invalid credentials" {
			t.Error("login response disclosed which credential was incorrect")
		}
	}
	reject(login("incorrect", totpCode(t, user.TOTPSecret)))
	reject(login(totpTestPassword, ""))
	reject(login(totpTestPassword, "invalid"))
	otp := totpCode(t, user.TOTPSecret)
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- login(totpTestPassword, otp) }()
	}
	first, second := <-responses, <-responses
	if second.Code == http.StatusOK {
		first, second = second, first
	}
	if first.Code != http.StatusOK || decodeJSONResponse[authSessionTestResponse](t, first).Token == "" {
		t.Fatalf("fresh OTP login: HTTP %d", first.Code)
	}
	reject(second)
	// A new application instance has no in-memory record of the previous login.
	app = NewWithConfig(app.Config)
	reject(login(totpTestPassword, otp))
	change := performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/password", map[string]string{
		"old_password": totpTestPassword, "new_password": "changed-password", "otp": otp,
	}, user.Token)
	if change.Code < 400 || change.Code >= 500 {
		t.Fatalf("password change accepted a used login OTP: HTTP %d", change.Code)
	}
}

func TestPasswordChangeRotatesSession(t *testing.T) {
	app := newTestApp(t)
	user := registerSessionUser(t, app)
	const newPassword = "changed-password"
	change := func(otp string) *httptest.ResponseRecorder {
		return performJSONRequest(t, app.Router, http.MethodPost, "/api/auth/password", map[string]string{
			"old_password": totpTestPassword, "new_password": newPassword, "otp": otp,
		}, user.Token)
	}
	if status := change("").Code; status < 400 || status >= 500 {
		t.Fatalf("missing OTP on password change: HTTP %d", status)
	}
	resp := change(totpCode(t, user.TOTPSecret))
	token := decodeJSONResponse[authSessionTestResponse](t, resp).Token
	if resp.Code != http.StatusOK || token == "" || token == user.Token || !strings.HasPrefix(resp.Header().Get("Set-Cookie"), "nav_token="+token+";") {
		t.Fatal("password change must issue a new session and cookie")
	}
	var stored models.User
	if err := app.DB.First(&stored, user.User.ID).Error; err != nil || auth.VerifyPassword(stored.PasswordHash, newPassword) != nil {
		t.Fatal("new password not persisted")
	}
	assertSessionRejected(t, app, user.Token)
	checkTOTPStatus(t, app, token, user.TOTPSecret)
}

func TestLegacySessionWithoutAuthVersionRejected(t *testing.T) {
	app := newTestApp(t)
	user := registerSessionUser(t, app)
	legacy := struct {
		UserID uint   `json:"user_id"`
		Email  string `json:"email"`
		jwt.RegisteredClaims
	}{user.User.ID, user.User.Email, jwt.RegisteredClaims{
		Issuer: app.Config.JWTIssuer, Subject: "auth", IssuedAt: jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacy).SignedString(app.Config.JWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	assertSessionRejected(t, app, token)
}
