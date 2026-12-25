package config

import (
	"bufio"
	"crypto/rand"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr           string
	DBPath         string
	JWTSecret      []byte
	JWTIssuer      string
	JWTTTL         time.Duration
	CookieDomain   string
	CookieSecure   bool
	FrontendOrigin string
	TrustedProxies []string
	GitHubClientID string
	GitHubSecret   string
	GitHubRedirect string
	GoogleClientID string
	GoogleSecret   string
	GoogleRedirect string
	AdminEmail     string
	AdminPassword  string
	AllowRegister  bool
}

func Load() *Config {
	loadDotEnv()
	cfg := &Config{
		Addr:           getenv("ADDR", ":8080"),
		DBPath:         getenv("SQLITE_PATH", "data/nav.db"),
		JWTSecret:      []byte(os.Getenv("JWT_SECRET")),
		JWTIssuer:      getenv("JWT_ISSUER", "mynav"),
		JWTTTL:         durationEnv("JWT_TTL", 72*time.Hour),
		CookieDomain:   os.Getenv("COOKIE_DOMAIN"),
		CookieSecure:   boolEnv("COOKIE_SECURE", false),
		FrontendOrigin: getenv("FRONTEND_ORIGIN", "http://localhost:5173"),
		GitHubClientID: os.Getenv("GITHUB_CLIENT_ID"),
		GitHubSecret:   os.Getenv("GITHUB_CLIENT_SECRET"),
		GitHubRedirect: getenv("GITHUB_REDIRECT", "http://localhost:8080/api/auth/github/callback"),
		GoogleClientID: os.Getenv("GOOGLE_CLIENT_ID"),
		GoogleSecret:   os.Getenv("GOOGLE_CLIENT_SECRET"),
		GoogleRedirect: getenv("GOOGLE_REDIRECT", "http://localhost:8080/api/auth/google/callback"),
		AdminEmail:     os.Getenv("ADMIN_EMAIL"),
		AdminPassword:  os.Getenv("ADMIN_PASSWORD"),
		AllowRegister:  boolEnv("ALLOW_REGISTER", true),
	}

	for _, proxy := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		if proxy = strings.TrimSpace(proxy); proxy != "" {
			cfg.TrustedProxies = append(cfg.TrustedProxies, proxy)
		}
	}
	switch strings.TrimSpace(string(cfg.JWTSecret)) {
	case "", "dev-secret-change", "change-me":
		cfg.JWTSecret = make([]byte, 32)
		rand.Read(cfg.JWTSecret)
		log.Println("JWT_SECRET missing or set to a public default; using a temporary key, sessions expire on restart")
	default:
		if len(cfg.JWTSecret) < 32 {
			log.Println("warning: use a random JWT_SECRET of at least 32 bytes in production")
		}
	}
	return cfg
}

// Minimal .env loader (no external dependency). Supports KEY=VALUE, ignores empty lines and lines starting with '#'.
func loadDotEnv() {
	f, err := os.Open(".env")
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		// preserve existing env if already set
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func boolEnv(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return def
}

func durationEnv(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		d, err := time.ParseDuration(v)
		if err == nil {
			return d
		}
	}
	return def
}
