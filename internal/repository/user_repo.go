package repository

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/crypto"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type userRepository struct {
	db  *gorm.DB
	pii *crypto.PIIEncryptor
}

func NewUserRepository(db *gorm.DB, pii *crypto.PIIEncryptor) domain.UserRepository {
	return &userRepository{db: db, pii: pii}
}

// decrypt replaces encrypted phone/email ciphertext with plaintext on a fetched user.
func (r *userRepository) decrypt(u *domain.User) {
	if u.Phone != nil {
		if plain, err := r.pii.Decrypt(*u.Phone); err == nil {
			u.Phone = &plain
		}
	}
	if u.Email != nil {
		if plain, err := r.pii.Decrypt(*u.Email); err == nil {
			u.Email = &plain
		}
	}
}

func (r *userRepository) decryptAll(users []domain.User) {
	for i := range users {
		r.decrypt(&users[i])
	}
}

func (r *userRepository) preload(db *gorm.DB) *gorm.DB {
	return db.Preload("Role").Preload("Organization")
}

func (r *userRepository) Create(ctx context.Context, user *domain.User) error {
	// Save plaintext so we can restore after encrypting for DB write
	plainPhone := user.Phone
	plainEmail := user.Email

	if user.Phone != nil {
		enc, err := r.pii.Encrypt(*user.Phone)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Phone)
		user.Phone = &enc
		user.PhoneToken = &tok
	}
	if user.Email != nil {
		enc, err := r.pii.Encrypt(*user.Email)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Email)
		user.Email = &enc
		user.EmailToken = &tok
	}

	err := r.db.WithContext(ctx).Create(user).Error

	// Restore plaintext so the caller sees decrypted values after Create returns
	user.Phone = plainPhone
	user.Email = plainEmail

	return err
}

// UpsertImport inserts or updates a user by primary key.
// Expects PasswordHash to already be set (bcrypt). Encrypts PII, sets search tokens.
// Safe to re-run — second call with the same ID updates the record.
func (r *userRepository) UpsertImport(ctx context.Context, user *domain.User) error {
	plainPhone := user.Phone
	plainEmail := user.Email

	if user.Phone != nil {
		enc, err := r.pii.Encrypt(*user.Phone)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Phone)
		user.Phone = &enc
		user.PhoneToken = &tok
	}
	if user.Email != nil {
		enc, err := r.pii.Encrypt(*user.Email)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Email)
		user.Email = &enc
		user.EmailToken = &tok
	}

	err := r.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name", "phone", "phone_token", "email", "email_token",
				"password_hash", "role_id", "is_active", "is_staff",
				"consent_given_at", "last_login_at", "metadata", "updated_at",
			}),
		}).
		Create(user).Error

	user.Phone = plainPhone
	user.Email = plainEmail

	return err
}

// Update writes mutable user fields back to the DB.
// Encrypts phone/email before writing; restores plaintext on the struct after.
func (r *userRepository) Update(ctx context.Context, user *domain.User) error {
	plainPhone := user.Phone
	plainEmail := user.Email

	updates := map[string]any{
		"username":     user.Username,
		"role_id":      user.RoleID,
		"is_active":    user.IsActive,
		"is_staff":     user.IsStaff,
		"metadata":     user.Metadata,
		"custom_fields": user.CustomFields,
		"updated_at":   user.UpdatedAt,
	}

	if user.Phone != nil {
		enc, err := r.pii.Encrypt(*user.Phone)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Phone)
		updates["phone"] = enc
		updates["phone_token"] = tok
		user.Phone = &enc
		user.PhoneToken = &tok
	}
	if user.Email != nil {
		enc, err := r.pii.Encrypt(*user.Email)
		if err != nil {
			return err
		}
		tok := r.pii.SearchToken(*user.Email)
		updates["email"] = enc
		updates["email_token"] = tok
		user.Email = &enc
		user.EmailToken = &tok
	}
	if user.PasswordHash != nil && *user.PasswordHash != "" {
		updates["password_hash"] = *user.PasswordHash
	}

	err := r.db.WithContext(ctx).Model(&domain.User{}).
		Where("id = ?", user.ID).
		Updates(updates).Error

	user.Phone = plainPhone
	user.Email = plainEmail
	return err
}

// Delete hard-deletes a user by primary key.
func (r *userRepository) Delete(ctx context.Context, id uuid.UUID) error {
	return r.db.WithContext(ctx).Delete(&domain.User{}, "id = ?", id).Error
}

func (r *userRepository) FindByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	var user domain.User
	if err := r.preload(r.db.WithContext(ctx)).First(&user, "id = ?", id).Error; err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (*domain.User, error) {
	tok := r.pii.SearchToken(phone)
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "phone_token = ? AND organization_id = ?", tok, orgID).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (*domain.User, error) {
	tok := r.pii.SearchToken(email)
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "email_token = ? AND organization_id = ?", tok, orgID).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByUsernameAndOrg(ctx context.Context, username string, orgID uuid.UUID) (*domain.User, error) {
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "name = ? AND organization_id = ?", username, orgID).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByPhoneGlobal(ctx context.Context, phone string) (*domain.User, error) {
	tok := r.pii.SearchToken(phone)
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "phone_token = ?", tok).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByEmailGlobal(ctx context.Context, email string) (*domain.User, error) {
	tok := r.pii.SearchToken(email)
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "email_token = ?", tok).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByUsernameGlobal(ctx context.Context, username string) (*domain.User, error) {
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "name = ?", username).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindByResetToken(ctx context.Context, token string) (*domain.User, error) {
	var user domain.User
	err := r.preload(r.db.WithContext(ctx)).
		First(&user, "reset_token = ?", token).Error
	if err != nil {
		return nil, err
	}
	r.decrypt(&user)
	return &user, nil
}

func (r *userRepository) FindAllByOrg(ctx context.Context, orgID uuid.UUID) ([]domain.User, error) {
	var users []domain.User
	err := r.preload(r.db.WithContext(ctx)).
		Where("organization_id = ?", orgID).
		Order("created_at desc").
		Find(&users).Error
	if err != nil {
		return nil, err
	}
	r.decryptAll(users)
	return users, nil
}

func (r *userRepository) CountByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.User{}).
		Where("organization_id = ?", orgID).Count(&count).Error
	return count, err
}

func (r *userRepository) ExistsByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (bool, error) {
	tok := r.pii.SearchToken(phone)
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.User{}).
		Where("phone_token = ? AND organization_id = ?", tok, orgID).Count(&count).Error
	return count > 0, err
}

func (r *userRepository) ExistsByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (bool, error) {
	tok := r.pii.SearchToken(email)
	var count int64
	err := r.db.WithContext(ctx).Model(&domain.User{}).
		Where("email_token = ? AND organization_id = ?", tok, orgID).Count(&count).Error
	return count > 0, err
}

func (r *userRepository) UpdateLastLogin(ctx context.Context, id uuid.UUID) error {
	now := time.Now()
	return r.db.WithContext(ctx).Model(&domain.User{}).
		Where("id = ?", id).
		Updates(map[string]any{"last_login_at": now, "updated_at": now}).Error
}

func (r *userRepository) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return r.db.WithContext(ctx).Model(&domain.User{}).
		Where("id = ?", id).
		Updates(map[string]any{"password_hash": hash, "updated_at": time.Now()}).Error
}

func (r *userRepository) ClearResetToken(ctx context.Context, id uuid.UUID) error {
	return r.db.WithContext(ctx).Model(&domain.User{}).
		Where("id = ?", id).
		Updates(map[string]any{
			"reset_token":        nil,
			"reset_token_expiry": nil,
			"updated_at":         time.Now(),
		}).Error
}

func (r *userRepository) SetResetToken(ctx context.Context, id uuid.UUID, token string, expiry int64) error {
	exp := time.Unix(expiry, 0)
	return r.db.WithContext(ctx).Model(&domain.User{}).
		Where("id = ?", id).
		Updates(map[string]any{
			"reset_token":        token,
			"reset_token_expiry": exp,
			"updated_at":         time.Now(),
		}).Error
}
