package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/crypto"
	"github.com/omerrana374/gatemint/pkg/email"
	"github.com/omerrana374/gatemint/pkg/phone"
	"gorm.io/gorm"
)

type authService struct {
	userRepo    domain.UserRepository
	rtRepo      domain.RefreshTokenRepository
	tokenSvc    domain.TokenService
	emailSender email.Sender
	phoneStrat  phone.Strategy
	bcryptCost  int
	baseURI     string
	auditLog    domain.AuditLogger
	attemptRepo domain.LoginAttemptRepository
}

func NewAuthService(
	userRepo domain.UserRepository,
	rtRepo domain.RefreshTokenRepository,
	tokenSvc domain.TokenService,
	emailSender email.Sender,
	phoneStrat phone.Strategy,
	bcryptCost int,
	baseURI string,
	auditLog domain.AuditLogger,
	attemptRepo domain.LoginAttemptRepository,
) domain.AuthService {
	return &authService{
		userRepo:    userRepo,
		rtRepo:      rtRepo,
		tokenSvc:    tokenSvc,
		emailSender: emailSender,
		phoneStrat:  phoneStrat,
		bcryptCost:  bcryptCost,
		baseURI:     baseURI,
		auditLog:    auditLog,
		attemptRepo: attemptRepo,
	}
}

func (s *authService) Login(ctx context.Context, req *domain.LoginRequest) (*domain.LoginResponse, error) {
	if req.MobileNumber == "" && req.Email == "" && req.Username == "" {
		return nil, domain.ErrNoLoginIdentifier
	}

	// Try matching identifiers in order: phone → email → username
	identifier := ""
	var (
		user *domain.User
		err  error
	)

	if req.MobileNumber != "" {
		normalized, nerr := phone.Normalize(req.MobileNumber, s.phoneStrat)
		if nerr != nil {
			return nil, domain.ErrInvalidCredentials
		}
		identifier = normalized
		// Use org-scoped lookup if OrgID provided, otherwise global lookup
		if req.OrgID != uuid.Nil {
			user, err = s.userRepo.FindByPhoneAndOrg(ctx, normalized, req.OrgID)
		} else {
			user, err = s.userRepo.FindByPhoneGlobal(ctx, normalized)
		}
	} else if req.Email != "" {
		identifier = req.Email
		// Use org-scoped lookup if OrgID provided, otherwise global lookup
		if req.OrgID != uuid.Nil {
			user, err = s.userRepo.FindByEmailAndOrg(ctx, req.Email, req.OrgID)
		} else {
			user, err = s.userRepo.FindByEmailGlobal(ctx, req.Email)
		}
	} else if req.Username != "" {
		identifier = req.Username
		// Use org-scoped lookup if OrgID provided, otherwise global lookup
		if req.OrgID != uuid.Nil {
			user, err = s.userRepo.FindByUsernameAndOrg(ctx, req.Username, req.OrgID)
		} else {
			user, err = s.userRepo.FindByUsernameGlobal(ctx, req.Username)
		}
	}

	// Brute force check — count recent failures for this identifier
	since := time.Now().Add(-domain.AttemptWindowSize)
	failCount, _ := s.attemptRepo.CountRecent(ctx, identifier, since)
	if failCount >= domain.MaxFailedAttempts {
		s.auditLog.Log(domain.AuditAccountLocked, domain.AuditFailure, nil, nil,
			req.IP, req.UserAgent, fmt.Sprintf("identifier=%s", identifier))
		return nil, domain.ErrAccountLocked
	}

	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			_ = s.attemptRepo.RecordFailure(ctx, identifier, req.IP)
			s.auditLog.Log(domain.AuditLoginFailed, domain.AuditFailure, nil, nil,
				req.IP, req.UserAgent, "user not found")
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}

	if !user.IsActive {
		s.auditLog.Log(domain.AuditLoginFailed, domain.AuditFailure, &user.ID, &user.OrganizationID,
			req.IP, req.UserAgent, "account inactive")
		return nil, domain.ErrUserInactive
	}

	if user.PasswordHash == nil || !crypto.CheckPassword(*user.PasswordHash, req.Password) {
		_ = s.attemptRepo.RecordFailure(ctx, identifier, req.IP)
		s.auditLog.Log(domain.AuditLoginFailed, domain.AuditFailure, &user.ID, &user.OrganizationID,
			req.IP, req.UserAgent, "wrong password")
		return nil, domain.ErrInvalidCredentials
	}

	// Success — clear failure records and proceed
	go func() { _ = s.attemptRepo.ClearFor(context.Background(), identifier) }()

	claims := buildTokenClaims(user)
	pair, err := s.tokenSvc.GenerateTokenPair(claims)
	if err != nil {
		return nil, err
	}

	rt := &domain.RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: s.tokenSvc.HashToken(pair.RefreshToken),
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour).Unix(),
	}
	if err := s.rtRepo.Store(ctx, rt); err != nil {
		return nil, err
	}

	go func() { _ = s.userRepo.UpdateLastLogin(context.Background(), user.ID) }()
	s.auditLog.Log(domain.AuditLogin, domain.AuditSuccess, &user.ID, &user.OrganizationID,
		req.IP, req.UserAgent, "")

	return &domain.LoginResponse{
		User:         buildUserResponse(user),
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    pair.ExpiresIn,
	}, nil
}

// Refresh validates a refresh token, fetches fresh user data, and issues a new token pair.
// The old refresh token is revoked (rotation) to prevent replay.
func (s *authService) Refresh(ctx context.Context, refreshToken, ip, ua string) (*domain.LoginResponse, error) {
	if refreshToken == "" {
		return nil, domain.ErrInvalidToken
	}

	// Validate the JWT signature and expiry
	claims, err := s.tokenSvc.ValidateRefreshToken(refreshToken)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}

	// Verify the token hash exists in DB (not already revoked)
	hash := s.tokenSvc.HashToken(refreshToken)
	stored, err := s.rtRepo.FindByHash(ctx, hash)
	if err != nil || stored == nil {
		return nil, domain.ErrInvalidToken
	}

	if time.Now().Unix() > stored.ExpiresAt {
		_ = s.rtRepo.DeleteByHash(ctx, hash)
		return nil, domain.ErrInvalidToken
	}

	// Fetch fresh user data
	user, err := s.userRepo.FindByID(ctx, claims.UserID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}

	if !user.IsActive {
		return nil, domain.ErrUserInactive
	}

	// Revoke old token (rotation)
	_ = s.rtRepo.DeleteByHash(ctx, hash)

	// Issue new pair
	newClaims := buildTokenClaims(user)
	pair, err := s.tokenSvc.GenerateTokenPair(newClaims)
	if err != nil {
		return nil, err
	}

	rt := &domain.RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: s.tokenSvc.HashToken(pair.RefreshToken),
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour).Unix(),
	}
	if err := s.rtRepo.Store(ctx, rt); err != nil {
		return nil, err
	}

	s.auditLog.Log(domain.AuditTokenRefreshed, domain.AuditSuccess, &user.ID, &user.OrganizationID, ip, ua, "")

	return &domain.LoginResponse{
		User:         buildUserResponse(user),
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    pair.ExpiresIn,
	}, nil
}

func (s *authService) Logout(ctx context.Context, refreshToken string) error {
	hash := s.tokenSvc.HashToken(refreshToken)

	// Verify token exists before deleting
	stored, err := s.rtRepo.FindByHash(ctx, hash)
	if err != nil || stored == nil {
		return domain.ErrInvalidToken
	}

	// Delete the token to revoke it
	return s.rtRepo.DeleteByHash(ctx, hash)
}

func (s *authService) GetUser(ctx context.Context, userID uuid.UUID) (*domain.UserResponse, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrUserNotFound
		}
		return nil, err
	}
	return buildUserResponse(user), nil
}

func (s *authService) ForgotPassword(ctx context.Context, req *domain.ForgotPasswordRequest) error {
	var (
		user *domain.User
		err  error
	)

	if req.MobileNumber != "" {
		if normalized, nerr := phone.Normalize(req.MobileNumber, s.phoneStrat); nerr == nil {
			user, err = s.userRepo.FindByPhoneGlobal(ctx, normalized)
		}
	} else if req.Email != "" {
		user, err = s.userRepo.FindByEmailGlobal(ctx, req.Email)
	}

	// Always return nil — never reveal whether user/email exists
	if err != nil || user == nil || user.Email == nil {
		return nil
	}

	token := uuid.New().String()
	expiry := time.Now().Add(24 * time.Hour).Unix()

	if err := s.userRepo.SetResetToken(ctx, user.ID, token, expiry); err != nil {
		return err
	}

	s.auditLog.Log(domain.AuditPasswordResetReq, domain.AuditSuccess, &user.ID, &user.OrganizationID, "", "", "")

	resetLink := fmt.Sprintf("%s/auth?action=reset&token=%s", s.baseURI, token)
	html := fmt.Sprintf(
		`<p>Click <a href="%s">here</a> to reset your password. This link expires in 24 hours.</p>`,
		resetLink,
	)

	go func() { _ = s.emailSender.Send(*user.Email, "Password Reset Request", html) }()

	return nil
}

func (s *authService) ResetPassword(ctx context.Context, req *domain.ResetPasswordRequest) error {
	if req.Token == "" || req.NewPassword == "" {
		return domain.ErrInvalidResetToken
	}
	if len(req.NewPassword) < 6 {
		return fmt.Errorf("password must be at least 6 characters")
	}

	user, err := s.userRepo.FindByResetToken(ctx, req.Token)
	if err != nil {
		return domain.ErrInvalidResetToken
	}

	if user.ResetTokenExpiry == nil || time.Now().After(*user.ResetTokenExpiry) {
		return domain.ErrInvalidResetToken
	}

	hash, err := crypto.HashPassword(req.NewPassword, s.bcryptCost)
	if err != nil {
		return err
	}

	if err := s.userRepo.UpdatePassword(ctx, user.ID, hash); err != nil {
		return err
	}
	_ = s.userRepo.ClearResetToken(ctx, user.ID)

	// Invalidate all existing refresh tokens so old sessions can't be reused
	go func() { _ = s.rtRepo.DeleteByUserID(context.Background(), user.ID) }()

	s.auditLog.Log(domain.AuditPasswordResetDone, domain.AuditSuccess, &user.ID, &user.OrganizationID, "", "", "")

	if user.Email != nil {
		go func() {
			_ = s.emailSender.Send(*user.Email, "Password Reset Successful",
				"<p>Your password has been reset. You can now log in with your new password.</p>")
		}()
	}

	return nil
}
