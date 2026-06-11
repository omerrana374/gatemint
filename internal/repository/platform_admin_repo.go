package repository

import (
	"context"

	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/gorm"
)

type platformAdminRepository struct{ db *gorm.DB }

func NewPlatformAdminRepository(db *gorm.DB) domain.PlatformAdminRepository {
	return &platformAdminRepository{db}
}

func (r *platformAdminRepository) Create(ctx context.Context, admin *domain.PlatformAdmin) error {
	return r.db.WithContext(ctx).Create(admin).Error
}

func (r *platformAdminRepository) FindByEmail(ctx context.Context, email string) (*domain.PlatformAdmin, error) {
	var admin domain.PlatformAdmin
	if err := r.db.WithContext(ctx).First(&admin, "email = ?", email).Error; err != nil {
		return nil, err
	}
	return &admin, nil
}

func (r *platformAdminRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.PlatformAdmin{}).Where("email = ?", email).Count(&count).Error
	return count > 0, err
}
