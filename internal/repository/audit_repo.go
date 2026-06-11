package repository

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/gorm"
)

type auditRepository struct{ db *gorm.DB }

func NewAuditRepository(db *gorm.DB) domain.AuditRepository {
	return &auditRepository{db}
}

func (r *auditRepository) Write(ctx context.Context, entry *domain.AuditLog) error {
	return r.db.WithContext(ctx).Create(entry).Error
}

func (r *auditRepository) FindByUser(ctx context.Context, userID uuid.UUID, limit int) ([]domain.AuditLog, error) {
	var logs []domain.AuditLog
	err := r.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("created_at desc").
		Limit(limit).
		Find(&logs).Error
	return logs, err
}

func (r *auditRepository) FindByOrg(ctx context.Context, orgID uuid.UUID, limit int) ([]domain.AuditLog, error) {
	var logs []domain.AuditLog
	err := r.db.WithContext(ctx).
		Where("organization_id = ?", orgID).
		Order("created_at desc").
		Limit(limit).
		Find(&logs).Error
	return logs, err
}

// asyncAuditLogger implements domain.AuditLogger — writes in a goroutine, never blocks callers.
type asyncAuditLogger struct {
	repo domain.AuditRepository
}

func NewAuditLogger(repo domain.AuditRepository) domain.AuditLogger {
	return &asyncAuditLogger{repo}
}

func (a *asyncAuditLogger) Log(
	action domain.AuditAction,
	outcome domain.AuditOutcome,
	userID, orgID *uuid.UUID,
	ip, ua, detail string,
) {
	entry := &domain.AuditLog{
		ID:        uuid.New(),
		Action:    action,
		Outcome:   outcome,
		UserID:    userID,
		OrganizationID: orgID,
		IPAddress: ip,
		UserAgent: ua,
		Detail:    detail,
		CreatedAt: time.Now(),
	}
	go func() {
		if err := a.repo.Write(context.Background(), entry); err != nil {
			log.Printf("[audit] failed to write log: %v", err)
		}
	}()
}
