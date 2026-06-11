package token

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/orenda/auth-service/internal/domain"
)

type jwtService struct {
	privateKey      *rsa.PrivateKey
	publicKey       *rsa.PublicKey
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
}

// authClaims is the internal JWT payload structure.
type authClaims struct {
	OrgID           uuid.UUID            `json:"org_id"`
	Username        string               `json:"username"`
	Phone           string               `json:"phone,omitempty"`
	Email           string               `json:"email,omitempty"`
	RoleID          *uuid.UUID           `json:"role_id,omitempty"` // Omitted if user has no assigned role
	RoleName        string               `json:"role_name,omitempty"`
	RoleLevel       int                  `json:"role_level,omitempty"`
	Permissions     domain.PermissionMap `json:"permissions"`
	Metadata        domain.JSONMap       `json:"metadata,omitempty"`
	IsPlatformAdmin bool                 `json:"is_platform_admin,omitempty"`
	jwt.RegisteredClaims
}

func NewJWTService(privateKeyPath, publicKeyPath string, accessTTL, refreshTTL int) (domain.TokenService, error) {
	privBytes, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, err
	}
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privBytes)
	if err != nil {
		return nil, err
	}

	pubBytes, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, err
	}
	pubKey, err := jwt.ParseRSAPublicKeyFromPEM(pubBytes)
	if err != nil {
		return nil, err
	}

	return &jwtService{
		privateKey:      privKey,
		publicKey:       pubKey,
		accessTokenTTL:  time.Duration(accessTTL) * time.Second,
		refreshTokenTTL: time.Duration(refreshTTL) * time.Second,
	}, nil
}

func (s *jwtService) GenerateTokenPair(claims *domain.TokenClaims) (*domain.TokenPair, error) {
	access, err := s.generate(claims, s.accessTokenTTL)
	if err != nil {
		return nil, err
	}
	refresh, err := s.generate(claims, s.refreshTokenTTL)
	if err != nil {
		return nil, err
	}
	return &domain.TokenPair{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int64(s.accessTokenTTL.Seconds()),
		TokenType:    "Bearer",
	}, nil
}

func (s *jwtService) ValidateAccessToken(tokenString string) (*domain.TokenClaims, error) {
	return s.parse(tokenString)
}

func (s *jwtService) ValidateRefreshToken(tokenString string) (*domain.TokenClaims, error) {
	return s.parse(tokenString)
}

func (s *jwtService) HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func (s *jwtService) parse(tokenString string) (*domain.TokenClaims, error) {
	t, err := jwt.ParseWithClaims(tokenString, &authClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return s.publicKey, nil
	})
	if err != nil {
		return nil, err
	}

	c, ok := t.Claims.(*authClaims)
	if !ok || !t.Valid {
		return nil, errors.New("invalid token claims")
	}

	userID, err := uuid.Parse(c.Subject)
	if err != nil {
		return nil, errors.New("invalid subject in token")
	}

	return &domain.TokenClaims{
		UserID:          userID,
		OrgID:           c.OrgID,
		Username:        c.Username,
		Phone:           c.Phone,
		Email:           c.Email,
		RoleID:          c.RoleID,
		RoleName:        c.RoleName,
		RoleLevel:       c.RoleLevel,
		Permissions:     c.Permissions,
		Metadata:        c.Metadata,
		IsPlatformAdmin: c.IsPlatformAdmin,
		Exp:             c.ExpiresAt.Unix(),
	}, nil
}

func (s *jwtService) generate(claims *domain.TokenClaims, ttl time.Duration) (string, error) {
	now := time.Now()
	c := authClaims{
		OrgID:           claims.OrgID,
		Username:        claims.Username,
		Phone:           claims.Phone,
		Email:           claims.Email,
		RoleID:          claims.RoleID,
		RoleName:        claims.RoleName,
		RoleLevel:       claims.RoleLevel,
		Permissions:     claims.Permissions,
		Metadata:        claims.Metadata,
		IsPlatformAdmin: claims.IsPlatformAdmin,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   claims.UserID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			Issuer:    "orenda-auth",
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(s.privateKey)
}
