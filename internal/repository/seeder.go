package repository

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/crypto"
)

// SeedPlatformAdmin creates the platform superadmin account on first run.
// Safe to call on every startup — skips if already exists.
func SeedPlatformAdmin(
	repo domain.PlatformAdminRepository,
	email, name, password string,
	bcryptCost int,
) {
	if email == "" || password == "" {
		log.Println("seeder: PLATFORM_ADMIN_EMAIL or PLATFORM_ADMIN_PASSWORD not set — skipping platform admin seed")
		return
	}

	ctx := context.Background()
	exists, err := repo.ExistsByEmail(ctx, email)
	if err != nil {
		log.Printf("seeder: error checking platform admin: %v", err)
		return
	}
	if exists {
		return // already seeded
	}

	hash, err := crypto.HashPassword(password, bcryptCost)
	if err != nil {
		log.Printf("seeder: failed to hash platform admin password: %v", err)
		return
	}

	admin := &domain.PlatformAdmin{
		ID:           uuid.New(),
		Email:        email,
		Name:         name,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	if err := repo.Create(ctx, admin); err != nil {
		log.Printf("seeder: failed to create platform admin: %v", err)
		return
	}

	log.Printf("seeder: platform admin created — email: %s", email)
}
