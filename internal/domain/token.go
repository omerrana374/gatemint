package domain

import "github.com/google/uuid"

// TokenClaims is embedded in the JWT.
// Contains core user fields only — no DB call required per request.
// IsPlatformAdmin=true means this token belongs to the service owner, not an org user.
// RoleID, RoleName, RoleLevel are optional — role is owned by the client and fetched via enrichment hook.
type TokenClaims struct {
	UserID          uuid.UUID     `json:"sub"`
	OrgID           uuid.UUID     `json:"org_id"`
	Username        string        `json:"username"`
	Phone           string        `json:"phone,omitempty"`
	Email           string        `json:"email,omitempty"`
	RoleID          *uuid.UUID    `json:"role_id,omitempty"` // Omitted if user has no assigned role
	RoleName        string        `json:"role_name,omitempty"`
	RoleLevel       int           `json:"role_level,omitempty"`
	Permissions     PermissionMap `json:"permissions"`
	Metadata        JSONMap       `json:"metadata,omitempty"`
	IsPlatformAdmin bool          `json:"is_platform_admin,omitempty"`
	Exp             int64         `json:"exp"` // Expiry unix timestamp (for API responses)
}

// TokenPair is returned on successful login.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"` // seconds
	TokenType    string `json:"token_type"` // "Bearer"
}

// RefreshToken represents a stored refresh token for logout/rotation.
type RefreshToken struct {
	ID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	UserID    uuid.UUID `gorm:"type:uuid;not null;index"`
	TokenHash string    `gorm:"not null;uniqueIndex"` // SHA-256 of the raw token
	ExpiresAt int64     `gorm:"not null"`             // unix timestamp
}
