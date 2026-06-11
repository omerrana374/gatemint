package repository

import (
	"context"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type roleRepository struct{ db *gorm.DB }

func NewRoleRepository(db *gorm.DB) domain.RoleRepository {
	return &roleRepository{db}
}

func (r *roleRepository) Create(ctx context.Context, role *domain.Role) error {
	return r.db.WithContext(ctx).Create(role).Error
}

func (r *roleRepository) Upsert(ctx context.Context, role *domain.Role) error {
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"name", "level", "description", "permissions", "updated_at"}),
		}).
		Create(role).Error
}

func (r *roleRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.Role, error) {
	var role domain.Role
	if err := r.db.WithContext(ctx).First(&role, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) FindByNameAndOrg(ctx context.Context, name string, orgID uuid.UUID) (*domain.Role, error) {
	var role domain.Role
	if err := r.db.WithContext(ctx).First(&role, "name = ? AND organization_id = ?", name, orgID).Error; err != nil {
		return nil, err
	}
	return &role, nil
}

func (r *roleRepository) FindByOrg(ctx context.Context, orgID uuid.UUID) ([]domain.Role, error) {
	var roles []domain.Role
	if err := r.db.WithContext(ctx).Where("organization_id = ?", orgID).Find(&roles).Error; err != nil {
		return nil, err
	}
	return roles, nil
}
