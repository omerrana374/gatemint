package domain

import (
	"time"

	"github.com/google/uuid"
)

// Role defines what a user can do within an organization.
// level: 0–100. Super Admin = 100 (bypasses all permission checks).
// permissions: JSONB boolean map e.g. {"schools.view": true, "users.create": false}
type Role struct {
	ID             uuid.UUID     `gorm:"type:uuid;primaryKey"`
	OrganizationID uuid.UUID     `gorm:"type:uuid;not null;index"`
	Name           string        `gorm:"not null"`
	Level          int           `gorm:"not null;default:0"`
	Description    string
	Permissions    PermissionMap `gorm:"type:jsonb;not null;default:'{}'"`
	CreatedAt      time.Time
	UpdatedAt      time.Time

	// Relationships
	Organization Organization `gorm:"foreignKey:OrganizationID"`
}
