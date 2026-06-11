package repository

import (
	"github.com/omerrana374/gatemint/internal/domain"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func NewDB(dsn string) (*gorm.DB, error) {
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Info),
	})
	if err != nil {
		return nil, err
	}

	// No pre-migration needed: Username and PasswordHash are now nullable (like ClientSecret)

	if err := db.AutoMigrate(
		&domain.Organization{},
		&domain.Role{},
		&domain.User{},
		&domain.RefreshToken{},
		&domain.PlatformAdmin{},
		&domain.AuditLog{},
		&domain.LoginAttempt{},
	); err != nil {
		return nil, err
	}

	// Unique indexes on search tokens (not plaintext — PII is encrypted)
	db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_name_org         ON roles(organization_id, name)`)
	db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone_token_org  ON users(organization_id, phone_token) WHERE phone_token IS NOT NULL`)
	db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_token_org  ON users(organization_id, email_token) WHERE email_token IS NOT NULL`)

	return db, nil
}
