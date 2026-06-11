package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// AuditAction enumerates every recordable auth event.
type AuditAction string

const (
	AuditLogin              AuditAction = "login"
	AuditLoginFailed        AuditAction = "login_failed"
	AuditLogout             AuditAction = "logout"
	AuditTokenRefreshed     AuditAction = "token_refreshed"
	AuditPasswordChanged    AuditAction = "password_changed"
	AuditPasswordResetReq   AuditAction = "password_reset_requested"
	AuditPasswordResetDone  AuditAction = "password_reset_completed"
	AuditUserCreated        AuditAction = "user_created"
	AuditOrgCreated         AuditAction = "org_created"
	AuditAccountLocked      AuditAction = "account_locked"
)

// AuditOutcome is either "success" or "failure".
type AuditOutcome string

const (
	AuditSuccess AuditOutcome = "success"
	AuditFailure AuditOutcome = "failure"
)

// AuditLog is an immutable record of a security-relevant event.
// Never updated, never deleted — append-only.
type AuditLog struct {
	ID             uuid.UUID    `gorm:"type:uuid;primaryKey"`
	Action         AuditAction  `gorm:"type:varchar(64);not null;index"`
	Outcome        AuditOutcome `gorm:"type:varchar(16);not null"`
	UserID         *uuid.UUID   `gorm:"type:uuid;index"`           // nil on failed login (user not found)
	OrganizationID *uuid.UUID   `gorm:"type:uuid;index"`
	IPAddress      string       `gorm:"type:varchar(64)"`
	UserAgent      string       `gorm:"type:text"`
	Detail         string       `gorm:"type:text"`                 // human-readable context, no PII
	CreatedAt      time.Time    `gorm:"not null;index"`
}

// AuditRepository writes audit events.
type AuditRepository interface {
	Write(ctx context.Context, log *AuditLog) error
	FindByUser(ctx context.Context, userID uuid.UUID, limit int) ([]AuditLog, error)
	FindByOrg(ctx context.Context, orgID uuid.UUID, limit int) ([]AuditLog, error)
}

// AuditLogger is the thin interface services use — fire-and-forget, never blocks.
type AuditLogger interface {
	Log(action AuditAction, outcome AuditOutcome, userID, orgID *uuid.UUID, ip, ua, detail string)
}
