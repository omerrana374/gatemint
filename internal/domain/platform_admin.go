package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// --- Import DTOs (bulk migration from existing system) ---

// ImportRoleInput is one role from the client's existing roles table.
type ImportRoleInput struct {
	ID          uuid.UUID     `json:"id"`
	Name        string        `json:"name"`
	Level       int           `json:"level"`       // 0–100; assign based on hierarchy if unknown
	Permissions PermissionMap `json:"permissions"` // {"schools.view": true, ...}
	Description string        `json:"description"`
}

// ImportUserInput is one user from the client's existing users table.
type ImportUserInput struct {
	ID             uuid.UUID  `json:"id"`
	Username       string     `json:"username"`
	MobileNumber   string     `json:"mobileNumber"` // any format — will be normalized
	Email          string     `json:"email"`
	PasswordHash   string     `json:"passwordHash"`   // full bcrypt hash ($2b$10$...)
	RoleID         uuid.UUID  `json:"roleId"`
	IsActive       bool       `json:"isActive"`
	IsStaff        bool       `json:"isStaff"`
	Metadata       JSONMap    `json:"metadata"`
	ConsentGivenAt *time.Time `json:"consentGivenAt"`
	CreatedAt      *time.Time `json:"createdAt"`
	LastLoginAt    *time.Time `json:"lastLoginAt"`
}

// ImportOrgRequest carries org info + roles + users for a full org migration.
// Safe to re-run — upserts by primary key (no duplicates on retry).
type ImportOrgRequest struct {
	// Org fields — if provided, the org is upserted before importing roles/users.
	// If omitted, the org identified by the URL {id} must already exist.
	OrgName        string  `json:"orgName"`
	OrgDisplayName string  `json:"orgDisplayName"`
	OrgLogoURL     string  `json:"orgLogoUrl"`
	Roles          []ImportRoleInput `json:"roles"`
	Users          []ImportUserInput `json:"users"`
}

// ImportOrgResponse reports what was imported.
type ImportOrgResponse struct {
	RolesImported int      `json:"rolesImported"`
	UsersImported int      `json:"usersImported"`
	Errors        []string `json:"errors,omitempty"` // per-record errors — import continues on failure
}

// PlatformAdmin is the service owner's account — can see all organizations and users.
// Completely separate from org-level users. Not tied to any organization.
type PlatformAdmin struct {
	ID           uuid.UUID `gorm:"type:uuid;primaryKey"`
	Email        string    `gorm:"uniqueIndex;not null"`
	Name         string    `gorm:"not null"`
	PasswordHash string    `gorm:"not null"`
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// PlatformAdminRepository handles persistence for platform admins.
type PlatformAdminRepository interface {
	Create(ctx context.Context, admin *PlatformAdmin) error
	FindByEmail(ctx context.Context, email string) (*PlatformAdmin, error)
	ExistsByEmail(ctx context.Context, email string) (bool, error)
}

// AdminService handles platform-level operations.
type AdminService interface {
	Login(ctx context.Context, email, password string) (*AdminLoginResponse, error)
	ListOrganizations(ctx context.Context) ([]AdminOrgSummary, error)
	ListOrgUsers(ctx context.Context, orgID uuid.UUID) ([]AdminUserSummary, error)
	// ImportOrg bulk-upserts roles and users for an existing org. Safe to re-run.
	ImportOrg(ctx context.Context, orgID uuid.UUID, req *ImportOrgRequest) (*ImportOrgResponse, error)
	// CreateOrganization creates or returns an existing organization. Idempotent by ID.
	CreateOrganization(ctx context.Context, req *CreateOrgRequest) (*OrganizationResponse, bool, error)
	// CreateRole creates or returns an existing role. Idempotent by ID.
	CreateRole(ctx context.Context, req *CreateRoleRequest) (*RoleResponse, bool, error)
	// CreateUser provisions a user in any organization. Used by service key callers during signup.
	CreateUser(ctx context.Context, req *AdminCreateUserRequest) (*UserResponse, error)
}

// --- Provisioning DTOs (used by client signup flows) ---

// AdminCreateUserRequest is used by POST /api/admin/users — service key or platform admin
// creates a user in any organization. Unlike CreateUserRequest, the caller must specify the org.
// RoleID is optional — role is owned by the organization.
type AdminCreateUserRequest struct {
	OrganizationID uuid.UUID  `json:"organizationId"`
	Username       string     `json:"username"`
	MobileNumber   string     `json:"mobileNumber"`
	Email          string     `json:"email"`
	Password       string     `json:"password"` // plaintext — service hashes it
	RoleID         *uuid.UUID `json:"roleId"` // Optional — omit if user has no role
	IsActive       bool       `json:"isActive"`
	IsStaff        bool       `json:"isStaff"`
	ConsentGiven   bool       `json:"consentGiven"`
	Metadata       JSONMap    `json:"metadata"`
}

type CreateOrgRequest struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

type CreateRoleRequest struct {
	ID             uuid.UUID     `json:"id"`
	Name           string        `json:"name"`
	Level          int           `json:"level"`
	OrganizationID uuid.UUID     `json:"organizationId"`
	Description    string        `json:"description"`
	Permissions    PermissionMap `json:"permissions"`
}

// --- Admin DTOs ---

type AdminLoginResponse struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int64  `json:"expiresIn"`
	Admin        struct {
		ID    uuid.UUID `json:"id"`
		Name  string    `json:"name"`
		Email string    `json:"email"`
	} `json:"admin"`
}

type AdminOrgSummary struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
	LogoURL     string    `json:"logoUrl"`
	IsActive    bool      `json:"isActive"`
	UserCount   int64     `json:"userCount"`
	CreatedAt   string    `json:"createdAt"`
}

type AdminUserSummary struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	Phone       string    `json:"phone"`
	Email       string    `json:"email"`
	RoleName    string    `json:"roleName"`
	RoleLevel   int       `json:"roleLevel"`
	IsActive    bool      `json:"isActive"`
	IsStaff     bool      `json:"isStaff"`
	LastLoginAt string    `json:"lastLoginAt"`
	CreatedAt   string    `json:"createdAt"`
}
