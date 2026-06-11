package domain

import (
	"time"

	"github.com/google/uuid"
)

// User represents an authenticated identity within an organization.
// Phone and email are stored AES-256-GCM encrypted.
// PhoneToken and EmailToken are deterministic HMAC search tokens used for DB lookups.
// CustomFields stores per-org enriched user data (roles, permissions, custom profile fields) as JSONB.
type User struct {
	ID               uuid.UUID   `gorm:"type:uuid;primaryKey"`
	OrganizationID   uuid.UUID   `gorm:"type:uuid;not null;index"`
	RoleID           *uuid.UUID  `gorm:"type:uuid"` // Nullable — role assigned by organization, not Taleemabad
	Username         *string     `gorm:"column:name;type:text"` // Maps to 'name' column in DB
	Phone            *string    // AES-256-GCM encrypted ciphertext
	PhoneToken       *string    `gorm:"index"` // HMAC search token for lookups
	Email            *string    // AES-256-GCM encrypted ciphertext
	EmailToken       *string    `gorm:"index"` // HMAC search token for lookups
	PasswordHash     *string    `gorm:"type:text"` // Nullable like ClientSecret
	IsActive         bool       `gorm:"not null;default:true"`
	IsStaff          bool       `gorm:"not null;default:true"`
	ConsentGivenAt   *time.Time // when user accepted terms
	ResetToken       *string
	ResetTokenExpiry *time.Time
	LastLoginAt      *time.Time
	Metadata         JSONMap    `gorm:"type:jsonb;default:'{}'"`
	CustomFields     JSONMap    `gorm:"type:jsonb;default:'{}'"`
	CreatedAt        time.Time
	UpdatedAt        time.Time

	// Relationships — preloaded on login/get-user
	Role         Role         `gorm:"foreignKey:RoleID"`
	Organization Organization `gorm:"foreignKey:OrganizationID"`
}
