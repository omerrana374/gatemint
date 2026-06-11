package domain

import (
	"context"

	"github.com/google/uuid"
)

// --- Repositories ---

type OrganizationRepository interface {
	Create(ctx context.Context, org *Organization) error
	// Upsert inserts or updates an org by primary key — used for bulk migration.
	Upsert(ctx context.Context, org *Organization) error
	FindByID(ctx context.Context, id uuid.UUID) (*Organization, error)
	FindByName(ctx context.Context, name string) (*Organization, error)
	FindAll(ctx context.Context) ([]Organization, error)
	ExistsByName(ctx context.Context, name string) (bool, error)
	UpdateClientSecret(ctx context.Context, id uuid.UUID, secret string) error
	UpdateCallbackURL(ctx context.Context, id uuid.UUID, callbackURL string) error
}

type RoleRepository interface {
	Create(ctx context.Context, role *Role) error
	// Upsert inserts or updates a role by primary key — used for bulk migration.
	Upsert(ctx context.Context, role *Role) error
	FindByID(ctx context.Context, id uuid.UUID) (*Role, error)
	FindByNameAndOrg(ctx context.Context, name string, orgID uuid.UUID) (*Role, error)
	FindByOrg(ctx context.Context, orgID uuid.UUID) ([]Role, error)
}

type UserRepository interface {
	Create(ctx context.Context, user *User) error
	// UpsertImport inserts or updates a user by primary key — used for bulk migration.
	// Expects a pre-hashed PasswordHash; encrypts PII; restores plaintext on return.
	UpsertImport(ctx context.Context, user *User) error
	// Update writes mutable user fields (encrypts PII, sets search tokens).
	// Restores plaintext phone/email on the struct after the write.
	Update(ctx context.Context, user *User) error
	// Delete hard-deletes a user by ID.
	Delete(ctx context.Context, id uuid.UUID) error
	FindByID(ctx context.Context, id uuid.UUID) (*User, error)
	FindByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (*User, error)
	FindByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (*User, error)
	FindByUsernameAndOrg(ctx context.Context, username string, orgID uuid.UUID) (*User, error)
	// Global lookups — used when the login request doesn't include an org identifier.
	// Returns the first active match. In single-org deployments this is unambiguous.
	FindByPhoneGlobal(ctx context.Context, phone string) (*User, error)
	FindByEmailGlobal(ctx context.Context, email string) (*User, error)
	FindByUsernameGlobal(ctx context.Context, username string) (*User, error)
	FindByResetToken(ctx context.Context, token string) (*User, error)
	ExistsByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (bool, error)
	ExistsByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (bool, error)
	FindAllByOrg(ctx context.Context, orgID uuid.UUID) ([]User, error)
	CountByOrg(ctx context.Context, orgID uuid.UUID) (int64, error)
	UpdateLastLogin(ctx context.Context, id uuid.UUID) error
	UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error
	ClearResetToken(ctx context.Context, id uuid.UUID) error
	SetResetToken(ctx context.Context, id uuid.UUID, token string, expiry int64) error
}

type RefreshTokenRepository interface {
	Store(ctx context.Context, rt *RefreshToken) error
	FindByHash(ctx context.Context, hash string) (*RefreshToken, error)
	DeleteByHash(ctx context.Context, hash string) error
	DeleteByUserID(ctx context.Context, userID uuid.UUID) error
}

// --- Services ---

type AuthService interface {
	Login(ctx context.Context, req *LoginRequest) (*LoginResponse, error)
	Refresh(ctx context.Context, refreshToken, ip, ua string) (*LoginResponse, error)
	Logout(ctx context.Context, refreshToken string) error
	GetUser(ctx context.Context, userID uuid.UUID) (*UserResponse, error)
	ForgotPassword(ctx context.Context, req *ForgotPasswordRequest) error
	ResetPassword(ctx context.Context, req *ResetPasswordRequest) error
}

type OrgService interface {
	Signup(ctx context.Context, req *OrgSignupRequest) (*OrgSignupResponse, error)
	CreateUser(ctx context.Context, req *CreateUserRequest) (*UserResponse, error)
	GetOrgUsers(ctx context.Context, orgID uuid.UUID) ([]UserResponse, error)
	UpdateUser(ctx context.Context, req *UpdateUserRequest) (*UserResponse, error)
	DeleteUser(ctx context.Context, userID, orgID uuid.UUID) error
}

type TokenService interface {
	GenerateTokenPair(claims *TokenClaims) (*TokenPair, error)
	ValidateAccessToken(tokenString string) (*TokenClaims, error)
	ValidateRefreshToken(tokenString string) (*TokenClaims, error)
	HashToken(token string) string
}

// --- DTOs ---

type OrgSignupRequest struct {
	OrganizationName string `json:"organizationName"`
	AdminEmail       string `json:"adminEmail"`
	ContactNumber    string `json:"contactNumber"`
	Password         string `json:"password"`
	ConsentGiven     bool   `json:"consentGiven"`
	// Populated by handler — not from JSON body
	IP        string `json:"-"`
	UserAgent string `json:"-"`
}

type OrgSignupResponse struct {
	User         *UserResponse         `json:"user"`
	Organization *OrganizationResponse `json:"organization"`
	AccessToken  string                `json:"accessToken"`
	RefreshToken string                `json:"refreshToken"`
	ExpiresIn    int64                 `json:"expiresIn"`
}

type LoginRequest struct {
	// Client sends identifier (one of: mobileNumber, email, or username) + password
	MobileNumber string `json:"mobileNumber"`
	Email        string `json:"email"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	// Populated by handler from HTTP request — not from JSON body
	OrgID     uuid.UUID `json:"-"` // Organization context for lookup
	IP        string    `json:"-"`
	UserAgent string    `json:"-"`
}

type LoginResponse struct {
	User         *UserResponse `json:"user"`
	AccessToken  string        `json:"accessToken"`
	RefreshToken string        `json:"refreshToken"`
	ExpiresIn    int64         `json:"expiresIn"`
}

type ForgotPasswordRequest struct {
	MobileNumber string `json:"mobileNumber"`
	Email        string `json:"email"`
	OrgID        uuid.UUID // resolved from tenant context or header
}

type ResetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

// UserResponse is the canonical UserWithRole shape returned by login and /api/user.
// Matches Client 1's expected structure exactly.
type UserResponse struct {
	ID                  uuid.UUID            `json:"id"`
	Name                string               `json:"name"`
	MobileNumber        string               `json:"mobileNumber"`
	Email               *string              `json:"email"`
	RoleID              *uuid.UUID           `json:"roleId,omitempty"` // Omitted if user has no assigned role
	OrganizationID      uuid.UUID            `json:"organizationId"`
	IsStaff             bool                 `json:"isStaff"`
	IsActive            bool                 `json:"isActive"`
	Phase               *string              `json:"phase"`
	IsWhatsappConnected bool                 `json:"isWhatsappConnected"`
	LastLoginAt         *string              `json:"lastLoginAt"`
	CreatedAt           string               `json:"createdAt"`
	UpdatedAt           string               `json:"updatedAt"`
	Metadata            JSONMap              `json:"metadata,omitempty"`
	Role                RoleResponse         `json:"role"`
	Organization        OrganizationResponse `json:"organization"`
}

type RoleResponse struct {
	ID             uuid.UUID     `json:"id"`
	Name           string        `json:"name"`
	Level          int           `json:"level"`
	OrganizationID uuid.UUID     `json:"organizationId"`
	Description    *string       `json:"description"`
	Permissions    PermissionMap `json:"permissions"`
}

type OrganizationResponse struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName,omitempty"`
	LogoURL     *string   `json:"logoUrl"`
}

// CreateUserRequest is used by POST /api/users — org admin creates a user in their org.
// RoleID is optional — if not provided, user has no role until organization assigns one (via enrichment hook or admin API).
type CreateUserRequest struct {
	Username     string     `json:"username"`
	MobileNumber string     `json:"mobileNumber"`
	Email        string     `json:"email"`
	Password     string     `json:"password"` // plaintext — service hashes it
	RoleID       *uuid.UUID `json:"roleId"` // Optional — omit if user has no role
	IsActive     bool       `json:"isActive"`
	IsStaff      bool       `json:"isStaff"`
	ConsentGiven bool       `json:"consentGiven"`
	Metadata     JSONMap    `json:"metadata"`
	// Populated by handler from JWT claims — not from JSON body
	OrgID     uuid.UUID `json:"-"`
	IP        string    `json:"-"`
	UserAgent string    `json:"-"`
}

// UpdateUserRequest is used by PUT /api/users/:id — org admin updates a user in their org.
// Password is optional: only updated when non-empty.
// RoleID is optional: omit to leave role unchanged.
type UpdateUserRequest struct {
	Username     string     `json:"username"`
	MobileNumber string     `json:"mobileNumber"`
	Email        string     `json:"email"`
	Password     string     `json:"password"`
	RoleID       *uuid.UUID `json:"roleId"` // Optional — omit to leave role unchanged
	IsActive     bool       `json:"isActive"`
	IsStaff      bool       `json:"isStaff"`
	Metadata     JSONMap    `json:"metadata"`
	// Populated by handler — not from JSON body
	UserID    uuid.UUID `json:"-"`
	OrgID     uuid.UUID `json:"-"`
	IP        string    `json:"-"`
	UserAgent string    `json:"-"`
}
