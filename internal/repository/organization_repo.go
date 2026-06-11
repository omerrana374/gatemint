package repository

import (
	"context"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type organizationRepository struct{ db *gorm.DB }

func NewOrganizationRepository(db *gorm.DB) domain.OrganizationRepository {
	return &organizationRepository{db}
}

func (r *organizationRepository) Create(ctx context.Context, org *domain.Organization) error {
	return r.db.WithContext(ctx).Create(org).Error
}

func (r *organizationRepository) Upsert(ctx context.Context, org *domain.Organization) error {
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"name", "display_name", "logo_url", "is_active", "updated_at"}),
		}).
		Create(org).Error
}

func (r *organizationRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).First(&org, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &org, nil
}

func (r *organizationRepository) FindByName(ctx context.Context, name string) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).First(&org, "name = ?", name).Error; err != nil {
		return nil, err
	}
	return &org, nil
}

func (r *organizationRepository) FindAll(ctx context.Context) ([]domain.Organization, error) {
	var orgs []domain.Organization
	if err := r.db.WithContext(ctx).Order("created_at desc").Find(&orgs).Error; err != nil {
		return nil, err
	}
	return orgs, nil
}

func (r *organizationRepository) ExistsByName(ctx context.Context, name string) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.Organization{}).Where("name = ?", name).Count(&count).Error
	return count > 0, err
}

func (r *organizationRepository) UpdateClientSecret(ctx context.Context, id uuid.UUID, secret string) error {
	return r.db.WithContext(ctx).Model(&domain.Organization{}).Where("id = ?", id).Update("client_secret", secret).Error
}

func (r *organizationRepository) UpdateCallbackURL(ctx context.Context, id uuid.UUID, callbackURL string) error {
	return r.db.WithContext(ctx).Model(&domain.Organization{}).Where("id = ?", id).Update("callback_url", callbackURL).Error
}
