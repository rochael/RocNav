package auth

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func GenerateTOTPSecret(email, issuer string) (secret string, url string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: email})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// ValidateTOTP returns the exact time step that must be consumed atomically.
func ValidateTOTP(secret, passcode string, now time.Time) (int64, bool) {
	const period = 30
	if secret == "" || len(passcode) != 6 {
		return 0, false
	}
	ok, err := totp.ValidateCustom(passcode, secret, now, totp.ValidateOpts{
		Period: period, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	return now.Unix() / period, err == nil && ok
}

func QRDataURL(keyURL string) string {
	if keyURL == "" {
		return ""
	}
	// Keep the enrollment secret local. Manual entry still works if rendering fails.
	key, err := otp.NewKeyFromURL(keyURL)
	if err != nil {
		return ""
	}
	img, err := key.Image(320, 320)
	if err != nil {
		return ""
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}
