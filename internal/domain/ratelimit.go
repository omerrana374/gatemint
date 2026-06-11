package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

const (
	MaxFailedAttempts  = 5               // lock after this many consecutive failures
	LockoutDuration    = 15 * time.Minute
	AttemptWindowSize  = 15 * time.Minute // rolling window for counting failures
)

// LoginAttempt tracks failed login attempts per identifier (phone/email) + IP.
// Used to enforce lockout after MaxFailedAttempts consecutive failures.
type LoginAttempt struct {
	ID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	Identifier string    `gorm:"type:varchar(256);not null;index"` // normalized phone or email
	IPAddress  string    `gorm:"type:varchar(64);not null;index"`
	FailedAt   time.Time `gorm:"not null;index"`
}

// LoginAttemptRepository manages failed attempt records.
type LoginAttemptRepository interface {
	// RecordFailure saves a failed attempt.
	RecordFailure(ctx context.Context, identifier, ip string) error
	// CountRecent returns the number of failures for identifier in the last window.
	CountRecent(ctx context.Context, identifier string, since time.Time) (int64, error)
	// ClearFor removes all failure records for identifier (call on successful login).
	ClearFor(ctx context.Context, identifier string) error
}
