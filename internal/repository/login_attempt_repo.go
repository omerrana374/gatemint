package repository

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/gorm"
)

type loginAttemptRepository struct{ db *gorm.DB }

func NewLoginAttemptRepository(db *gorm.DB) domain.LoginAttemptRepository {
	return &loginAttemptRepository{db}
}

func (r *loginAttemptRepository) RecordFailure(ctx context.Context, identifier, ip string) error {
	return r.db.WithContext(ctx).Create(&domain.LoginAttempt{
		ID:         uuid.New(),
		Identifier: identifier,
		IPAddress:  ip,
		FailedAt:   time.Now(),
	}).Error
}

func (r *loginAttemptRepository) CountRecent(ctx context.Context, identifier string, since time.Time) (int64, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.LoginAttempt{}).
		Where("identifier = ? AND failed_at > ?", identifier, since).
		Count(&count).Error
	return count, err
}

func (r *loginAttemptRepository) ClearFor(ctx context.Context, identifier string) error {
	return r.db.WithContext(ctx).
		Where("identifier = ?", identifier).
		Delete(&domain.LoginAttempt{}).Error
}
