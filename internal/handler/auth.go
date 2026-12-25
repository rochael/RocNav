package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/rochael/RocNav/internal/auth"
	"github.com/rochael/RocNav/internal/config"
	"github.com/rochael/RocNav/internal/models"
	"github.com/rochael/RocNav/internal/service"
)

type AuthHandler struct {
	svc *service.AuthService
	cfg *config.Config
}

func NewAuthHandler(svc *service.AuthService, cfg *config.Config) *AuthHandler {
	return &AuthHandler{svc: svc, cfg: cfg}
}

func (h *AuthHandler) Me(c *gin.Context) {
	user := getCurrentUserFromContext(c)
	c.JSON(http.StatusOK, gin.H{
		"user":           userResponse(user),
		"allow_register": h.cfg.AllowRegister,
	})
}

func (h *AuthHandler) Register(c *gin.Context) {
	if !h.cfg.AllowRegister {
		c.JSON(http.StatusForbidden, gin.H{"error": "registration disabled"})
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Nickname string `json:"nickname"`
	}
	if err := c.BindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	result, err := h.svc.Register(&service.RegisterRequest{
		Email:    req.Email,
		Password: req.Password,
		Nickname: req.Nickname,
	})
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	h.SetTokenCookie(c, result.Token)
	c.JSON(http.StatusOK, gin.H{
		"user": userResponse(result.User), "token": result.Token,
		"totp_secret": result.TOTPSecret, "totp_url": result.TOTPURL, "qr_code": auth.QRDataURL(result.TOTPURL),
	})
}

func (h *AuthHandler) Login(c *gin.Context) {
	req := c.MustGet("loginRequest").(*service.LoginRequest)
	user, token, err := h.svc.Login(req)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	h.SetTokenCookie(c, token)
	c.JSON(http.StatusOK, gin.H{"user": userResponse(user), "token": token})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	h.ClearTokenCookie(c)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	user := c.MustGet("user").(*models.User)
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		OTP         string `json:"otp"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	token, err := h.svc.ChangePassword(user, req.OldPassword, req.NewPassword, req.OTP)
	if err != nil {
		credentialError(c, err)
		return
	}
	h.SetTokenCookie(c, token)
	c.JSON(http.StatusOK, gin.H{"ok": true, "token": token})
}

func (h *AuthHandler) GetTOTP(c *gin.Context) {
	user := c.MustGet("user").(*models.User)
	c.JSON(http.StatusOK, gin.H{"enabled": user.TOTPSecret != "", "password_enabled": user.PasswordHash != ""})
}

func (h *AuthHandler) StartTOTPReset(c *gin.Context) {
	user := c.MustGet("user").(*models.User)
	var req struct {
		Password string `json:"password"`
		OTP      string `json:"otp"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	secret, keyURL, err := h.svc.StartTOTPReset(user, req.Password, req.OTP)
	if err != nil {
		credentialError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"secret": secret, "url": keyURL, "qr_code": auth.QRDataURL(keyURL)})
}

func (h *AuthHandler) ConfirmTOTPReset(c *gin.Context) {
	user := c.MustGet("user").(*models.User)
	var req struct {
		Secret string `json:"secret"`
		OTP    string `json:"otp"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	token, err := h.svc.ConfirmTOTPReset(user, req.Secret, req.OTP)
	if err != nil {
		credentialError(c, err)
		return
	}
	h.SetTokenCookie(c, token)
	c.JSON(http.StatusOK, gin.H{"ok": true, "token": token})
}

func credentialError(c *gin.Context, err error) {
	switch err {
	case service.ErrInvalidCredentials, service.ErrInvalidOTP, service.ErrPasswordLength, service.ErrTOTPResetExpired:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "credential update failed"})
	}
}

func (h *AuthHandler) SetTokenCookie(c *gin.Context, token string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("nav_token", token, int(h.cfg.JWTTTL.Seconds()), "/", h.cfg.CookieDomain, h.cfg.CookieSecure, true)
}

func (h *AuthHandler) ClearTokenCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie("nav_token", "", -1, "/", h.cfg.CookieDomain, h.cfg.CookieSecure, true)
}

func userResponse(u *models.User) any {
	if u == nil {
		return nil
	}
	return gin.H{
		"id":        u.ID,
		"email":     u.Email,
		"nickname":  u.Nickname,
		"enabled":   u.Enabled,
		"is_admin":  u.IsAdmin,
		"github_id": u.GitHubID,
		"google_id": u.GoogleID,
	}
}

func getCurrentUserFromContext(c *gin.Context) *models.User {
	if u, ok := c.Get("user"); ok {
		return u.(*models.User)
	}
	return nil
}
