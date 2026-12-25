package auth

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPRejectsAdjacentSteps(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0)
	for _, offset := range []time.Duration{-30 * time.Second, 30 * time.Second} {
		code, err := totp.GenerateCode(secret, now.Add(offset))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ValidateTOTP(secret, code, now); ok {
			t.Error("accepted a code from a different time step")
		}
	}
}
