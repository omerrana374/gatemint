package domain

import (
	"time"

	"github.com/google/uuid"
)

type Organization struct {
	ID           uuid.UUID      `gorm:"type:uuid;primaryKey"`
	Name         string         `gorm:"uniqueIndex;not null"`
	DisplayName  string
	LogoURL      string
	IsActive     bool           `gorm:"default:true"`
	ClientSecret *string        `gorm:"type:text;unique"` // HTTP Basic Auth credential for POST /api/verify-token (nullable until generated)
	CallbackURL  string         `gorm:"type:text"`        // Where to redirect after Login/Signup with Taleemabad
	Metadata     JSONMap        `gorm:"type:jsonb;default:'{}'"`
	CreatedAt    time.Time
	UpdatedAt    time.Time

	// Relationships
	Roles []Role `gorm:"foreignKey:OrganizationID"`
	Users []User `gorm:"foreignKey:OrganizationID"`
}
