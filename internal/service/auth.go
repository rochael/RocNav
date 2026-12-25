package service

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rochael/RocNav/internal/auth"
	"github.com/rochael/RocNav/internal/models"
	"github.com/rochael/RocNav/internal/repository"
)

type AuthService struct {
	userRepo     *repository.UserRepository
	shortcutRepo *repository.ShortcutRepository
	linkRepo     *repository.LinkRepository
	jwtSecret    []byte
	jwtIssuer    string
	jwtTTL       int64
	totpResets   sync.Map // user ID -> *totpReset
}

func NewAuthService(userRepo *repository.UserRepository, shortcutRepo *repository.ShortcutRepository, linkRepo *repository.LinkRepository, jwtSecret []byte, jwtIssuer string, jwtTTL int64) *AuthService {
	return &AuthService{
		userRepo:     userRepo,
		shortcutRepo: shortcutRepo,
		linkRepo:     linkRepo,
		jwtSecret:    jwtSecret,
		jwtIssuer:    jwtIssuer,
		jwtTTL:       jwtTTL,
	}
}

type RegisterRequest struct {
	Email    string
	Password string
	Nickname string
}

type AuthResult struct {
	User       *models.User
	Token      string
	TOTPSecret string
	TOTPURL    string
}

func (s *AuthService) Register(req *RegisterRequest) (*AuthResult, error) {
	email := strings.TrimSpace(strings.ToLower(req.Email))
	if email == "" || req.Password == "" {
		return nil, errors.New("email and password required")
	}
	if len(req.Password) < 6 {
		return nil, errors.New("password too short")
	}

	secret, urlStr, err := auth.GenerateTOTPSecret(email, s.jwtIssuer)
	if err != nil {
		return nil, errors.New("cannot create totp")
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		return nil, errors.New("cannot hash password")
	}

	user := &models.User{
		Email:        email,
		PasswordHash: hash,
		Nickname:     req.Nickname,
		TOTPSecret:   secret,
		Enabled:      true,
	}

	if err := s.userRepo.Create(user); err != nil {
		return nil, errors.New("user exists")
	}

	// Seed shortcuts from default public links
	if ids, err := s.linkRepo.ListDefaultPublicLinkIDs(); err == nil && len(ids) > 0 {
		strIDs := make([]string, len(ids))
		for i, id := range ids {
			strIDs[i] = fmt.Sprintf("%d", id)
		}
		s.shortcutRepo.Upsert(user.ID, strings.Join(strIDs, ","))
	}

	token, err := s.IssueToken(user)
	if err != nil {
		return nil, errors.New("cannot create session")
	}

	return &AuthResult{
		User:       user,
		Token:      token,
		TOTPSecret: secret,
		TOTPURL:    urlStr,
	}, nil
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	OTP      string `json:"otp"`
}

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidOTP         = errors.New("invalid otp")
	ErrPasswordLength     = errors.New("invalid password length")
	ErrTOTPResetExpired   = errors.New("totp reset expired")
)

func (s *AuthService) IssueToken(user *models.User) (string, error) {
	return auth.GenerateJWT(s.jwtSecret, s.jwtIssuer, time.Duration(s.jwtTTL)*time.Second, user.ID, user.Email, user.AuthVersion)
}

func (s *AuthService) Login(req *LoginRequest) (*models.User, string, error) {
	now := time.Now()
	email := strings.TrimSpace(strings.ToLower(req.Email))
	user, err := s.userRepo.FindByEmail(email)
	if err != nil || !user.Enabled {
		return nil, "", ErrInvalidCredentials
	}
	if err := s.verifyCredentials(user, req.Password, req.OTP, now); err != nil {
		return nil, "", err
	}
	token, err := s.IssueToken(user)
	return user, token, err
}

// Login, password changes and authenticator changes share one replay counter.
func (s *AuthService) verifyCredentials(user *models.User, password, code string, now time.Time) error {
	if password == "" || auth.VerifyPassword(user.PasswordHash, password) != nil {
		return ErrInvalidCredentials
	}
	if user.TOTPSecret == "" {
		return nil
	}
	step, valid := auth.ValidateTOTP(user.TOTPSecret, code, now)
	if !valid {
		return ErrInvalidCredentials
	}
	used, err := s.userRepo.ConsumeTOTP(user, step)
	if err != nil {
		return err
	}
	if !used {
		return ErrInvalidCredentials
	}
	return nil
}

func (s *AuthService) ChangePassword(user *models.User, oldPwd, newPwd, code string) (string, error) {
	if len(newPwd) < 6 || len(newPwd) > 72 {
		return "", ErrPasswordLength
	}
	if err := s.verifyCredentials(user, oldPwd, code, time.Now()); err != nil {
		return "", err
	}
	hash, err := auth.HashPassword(newPwd)
	if err != nil {
		return "", err
	}
	updated, err := s.userRepo.ReplacePassword(user, hash)
	if err != nil {
		return "", err
	}
	if !updated {
		return "", ErrInvalidCredentials
	}
	user.AuthVersion++
	return s.IssueToken(user)
}

type totpReset struct {
	secret      string
	authVersion uint
	expires     time.Time
}

func (s *AuthService) StartTOTPReset(user *models.User, password, code string) (string, string, error) {
	if err := s.verifyCredentials(user, password, code, time.Now()); err != nil {
		return "", "", err
	}
	secret, keyURL, err := auth.GenerateTOTPSecret(user.Email, s.jwtIssuer)
	if err != nil {
		return "", "", err
	}
	const ttl = 10 * time.Minute
	id := user.ID
	reset := &totpReset{secret: secret, authVersion: user.AuthVersion, expires: time.Now().Add(ttl)}
	s.totpResets.Store(id, reset)
	time.AfterFunc(ttl, func() { s.totpResets.CompareAndDelete(id, reset) })
	return secret, keyURL, nil
}

func (s *AuthService) ConfirmTOTPReset(user *models.User, secret, code string) (string, error) {
	value, ok := s.totpResets.Load(user.ID)
	if !ok {
		return "", ErrTOTPResetExpired
	}
	now := time.Now()
	reset := value.(*totpReset)
	if reset.secret != secret || reset.authVersion != user.AuthVersion || !now.Before(reset.expires) {
		return "", ErrTOTPResetExpired
	}
	step, valid := auth.ValidateTOTP(reset.secret, code, now)
	if !valid {
		return "", ErrInvalidOTP
	}
	// Consume only the challenge we verified, even if another tab started a reset.
	if !s.totpResets.CompareAndDelete(user.ID, reset) {
		return "", ErrTOTPResetExpired
	}
	updated, err := s.userRepo.ReplaceTOTP(user, reset.secret, step)
	if err != nil {
		return "", err
	}
	if !updated {
		return "", ErrTOTPResetExpired
	}
	user.AuthVersion++
	return s.IssueToken(user)
}

func (s *AuthService) FindUserByEmail(email string) (*models.User, error) {
	return s.userRepo.FindByEmail(email)
}

func (s *AuthService) FindUserByID(id uint) (*models.User, error) {
	return s.userRepo.FindByID(id)
}

func (s *AuthService) UpdateUser(user *models.User) error {
	return s.userRepo.Update(user)
}

func (s *AuthService) GetCurrentUser(tokenStr string) (*models.User, error) {
	if tokenStr == "" {
		return nil, nil
	}
	claims, err := auth.ParseJWT(s.jwtSecret, tokenStr)
	if err != nil {
		return nil, err
	}
	user, err := s.userRepo.FindByID(claims.UserID)
	if err != nil || !user.Enabled || user.AuthVersion != claims.AuthVersion || claims.Issuer != s.jwtIssuer {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}
