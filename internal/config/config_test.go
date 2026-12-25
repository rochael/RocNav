package config

import (
	"bytes"
	"testing"
)

func TestJWTSecretDoesNotUsePublicDefaults(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, value := range []string{"", "dev-secret-change", "change-me"} {
		t.Setenv("JWT_SECRET", value)
		first, second := Load().JWTSecret, Load().JWTSecret
		if len(first) < 32 || bytes.Equal(first, second) {
			t.Error("missing or example JWT_SECRET must use a fresh temporary key")
		}
	}
	const configured = "a-configured-key-for-testing-only"
	t.Setenv("JWT_SECRET", configured)
	if string(Load().JWTSecret) != configured {
		t.Error("configured signing key was ignored")
	}
}
