package service

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/crypto"
	"github.com/omerrana374/gatemint/pkg/phone"
)

type orgService struct {
	orgRepo    domain.OrganizationRepository
	roleRepo   domain.RoleRepository
	userRepo   domain.UserRepository
	rtRepo     domain.RefreshTokenRepository
	tokenSvc   domain.TokenService
	phoneStrat phone.Strategy
	bcryptCost int
	auditLog   domain.AuditLogger
}

func NewOrgService(
	orgRepo domain.OrganizationRepository,
	roleRepo domain.RoleRepository,
	userRepo domain.UserRepository,
	rtRepo domain.RefreshTokenRepository,
	tokenSvc domain.TokenService,
	phoneStrat phone.Strategy,
	bcryptCost int,
	auditLog domain.AuditLogger,
) domain.OrgService {
	return &orgService{
		orgRepo:    orgRepo,
		roleRepo:   roleRepo,
		userRepo:   userRepo,
		rtRepo:     rtRepo,
		tokenSvc:   tokenSvc,
		phoneStrat: phoneStrat,
		bcryptCost: bcryptCost,
		auditLog:   auditLog,
	}
}

// CreateUser creates a user within an existing org. Called by org admins via POST /api/users.
func (s *orgService) CreateUser(ctx context.Context, req *domain.CreateUserRequest) (*domain.UserResponse, error) {
	if req.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if req.MobileNumber == "" && req.Email == "" {
		return nil, domain.ErrNoLoginIdentifier
	}
	if req.Password == "" {
		return nil, fmt.Errorf("password is required")
	}
	if len(req.Password) < 6 {
		return nil, fmt.Errorf("password must be at least 6 characters")
	}

	// Validate role belongs to this org (if role is provided)
	var role *domain.Role
	if req.RoleID != nil {
		var err error
		role, err = s.roleRepo.FindByID(ctx, *req.RoleID)
		if err != nil {
			return nil, fmt.Errorf("role not found")
		}
		if role.OrganizationID != req.OrgID {
			return nil, fmt.Errorf("role does not belong to this organization")
		}
	}

	if req.MobileNumber != "" {
		normalized, nerr := phone.Normalize(req.MobileNumber, s.phoneStrat)
		if nerr != nil {
			return nil, nerr
		}
		req.MobileNumber = normalized
		if exists, err := s.userRepo.ExistsByPhoneAndOrg(ctx, normalized, req.OrgID); err != nil {
			return nil, err
		} else if exists {
			return nil, domain.ErrUserAlreadyExists
		}
	}

	if req.Email != "" {
		if exists, err := s.userRepo.ExistsByEmailAndOrg(ctx, req.Email, req.OrgID); err != nil {
			return nil, err
		} else if exists {
			return nil, domain.ErrUserAlreadyExists
		}
	}

	hash, err := crypto.HashPassword(req.Password, s.bcryptCost)
	if err != nil {
		return nil, err
	}

	var consentAt *time.Time
	if req.ConsentGiven {
		now := time.Now()
		consentAt = &now
	}

	metadata := req.Metadata
	if metadata == nil {
		metadata = domain.JSONMap{}
	}

	now := time.Now()
	user := &domain.User{
		ID:             uuid.New(),
		OrganizationID: req.OrgID,
		RoleID:         req.RoleID,
		Username:       &req.Username,
		PasswordHash:   &hash,
		IsActive:       req.IsActive,
		IsStaff:        req.IsStaff,
		ConsentGivenAt: consentAt,
		Metadata:       metadata,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if req.MobileNumber != "" {
		user.Phone = &req.MobileNumber
	}
	if req.Email != "" {
		user.Email = &req.Email
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, err
	}

	org, err := s.orgRepo.FindByID(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	if role != nil {
		user.Role = *role
	}
	user.Organization = *org

	s.auditLog.Log(domain.AuditUserCreated, domain.AuditSuccess, &user.ID, &req.OrgID,
		req.IP, req.UserAgent, "created by org admin")

	return buildUserResponse(user), nil
}

// GetOrgUsers returns all users belonging to an organization.
func (s *orgService) GetOrgUsers(ctx context.Context, orgID uuid.UUID) ([]domain.UserResponse, error) {
	users, err := s.userRepo.FindAllByOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	result := make([]domain.UserResponse, len(users))
	for i := range users {
		result[i] = *buildUserResponse(&users[i])
	}
	return result, nil
}

// UpdateUser updates a user within an org. Called by org admins via PUT /api/users/:id.
func (s *orgService) UpdateUser(ctx context.Context, req *domain.UpdateUserRequest) (*domain.UserResponse, error) {
	existing, err := s.userRepo.FindByID(ctx, req.UserID)
	if err != nil {
		return nil, domain.ErrUserNotFound
	}
	if existing.OrganizationID != req.OrgID {
		return nil, domain.ErrUserNotFound // don't leak cross-org existence
	}

	// Validate role if provided
	if req.RoleID != nil {
		role, err := s.roleRepo.FindByID(ctx, *req.RoleID)
		if err != nil {
			return nil, fmt.Errorf("role not found")
		}
		if role.OrganizationID != req.OrgID {
			return nil, fmt.Errorf("role does not belong to this organization")
		}
		existing.RoleID = req.RoleID
		existing.Role = *role
	}

	if req.Username != "" {
		existing.Username = &req.Username
	}

	if req.MobileNumber != "" {
		normalized, nerr := phone.Normalize(req.MobileNumber, s.phoneStrat)
		if nerr != nil {
			return nil, nerr
		}
		// Only check uniqueness if the number actually changed
		if existing.Phone == nil || normalized != *existing.Phone {
			if exists, err := s.userRepo.ExistsByPhoneAndOrg(ctx, normalized, req.OrgID); err != nil {
				return nil, err
			} else if exists {
				return nil, domain.ErrUserAlreadyExists
			}
		}
		existing.Phone = &normalized
	}

	if req.Email != "" {
		if existing.Email == nil || req.Email != *existing.Email {
			if exists, err := s.userRepo.ExistsByEmailAndOrg(ctx, req.Email, req.OrgID); err != nil {
				return nil, err
			} else if exists {
				return nil, domain.ErrUserAlreadyExists
			}
		}
		existing.Email = &req.Email
	}

	if req.Password != "" {
		hash, herr := crypto.HashPassword(req.Password, s.bcryptCost)
		if herr != nil {
			return nil, herr
		}
		existing.PasswordHash = &hash
	}

	existing.IsActive = req.IsActive
	existing.IsStaff = req.IsStaff

	if req.Metadata != nil {
		existing.Metadata = req.Metadata
	}

	existing.UpdatedAt = time.Now()

	if err := s.userRepo.Update(ctx, existing); err != nil {
		return nil, err
	}

	s.auditLog.Log(domain.AuditUserCreated, domain.AuditSuccess, &existing.ID, &req.OrgID,
		req.IP, req.UserAgent, "updated by org admin")

	return buildUserResponse(existing), nil
}

// DeleteUser hard-deletes a user and revokes all their sessions.
func (s *orgService) DeleteUser(ctx context.Context, userID, orgID uuid.UUID) error {
	existing, err := s.userRepo.FindByID(ctx, userID)
	if err != nil {
		return domain.ErrUserNotFound
	}
	if existing.OrganizationID != orgID {
		return domain.ErrUserNotFound
	}

	// Revoke all active refresh tokens
	_ = s.rtRepo.DeleteByUserID(ctx, userID)

	return s.userRepo.Delete(ctx, userID)
}

// Signup creates a new organization, seeds a Super Admin role, and creates the first admin user.
// Mirrors Client 1's Flow A: POST /api/organizations/signup
func (s *orgService) Signup(ctx context.Context, req *domain.OrgSignupRequest) (*domain.OrgSignupResponse, error) {
	if req.OrganizationName == "" || req.ContactNumber == "" || req.Password == "" {
		return nil, domain.ErrNoLoginIdentifier
	}

	// Normalize phone
	normalized, err := phone.Normalize(req.ContactNumber, s.phoneStrat)
	if err != nil {
		return nil, err
	}

	// Check org name uniqueness
	if exists, err := s.orgRepo.ExistsByName(ctx, req.OrganizationName); err != nil {
		return nil, err
	} else if exists {
		return nil, domain.ErrOrgAlreadyExists
	}

	// Hash password
	hash, err := crypto.HashPassword(req.Password, s.bcryptCost)
	if err != nil {
		return nil, err
	}

	// Create organization
	org := &domain.Organization{
		ID:       uuid.New(),
		Name:     req.OrganizationName,
		IsActive: true,
		Metadata: domain.JSONMap{},
	}
	if err := s.orgRepo.Create(ctx, org); err != nil {
		return nil, err
	}

	s.auditLog.Log(domain.AuditOrgCreated, domain.AuditSuccess, nil, &org.ID,
		req.IP, req.UserAgent, org.Name)

	// Seed Super Admin role for this org
	superAdminRole := &domain.Role{
		ID:             uuid.New(),
		OrganizationID: org.ID,
		Name:           "Super Admin",
		Level:          100,
		Description:    "Full access. Bypasses all permission checks.",
		Permissions:    domain.PermissionMap{},
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	if err := s.roleRepo.Create(ctx, superAdminRole); err != nil {
		return nil, err
	}

	// Create the first admin user
	var userEmail *string
	if req.AdminEmail != "" {
		userEmail = &req.AdminEmail
	}

	var consentAt *time.Time
	if req.ConsentGiven {
		now := time.Now()
		consentAt = &now
	}

	adminUsername := "Admin"
	roleID := superAdminRole.ID
	user := &domain.User{
		ID:             uuid.New(),
		OrganizationID: org.ID,
		RoleID:         &roleID,
		Username:       &adminUsername,
		Phone:          &normalized,
		Email:          userEmail,
		PasswordHash:   &hash,
		IsActive:       true,
		IsStaff:        true,
		ConsentGivenAt: consentAt,
		Metadata:       domain.JSONMap{},
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, err
	}

	s.auditLog.Log(domain.AuditUserCreated, domain.AuditSuccess, &user.ID, &org.ID,
		req.IP, req.UserAgent, "first admin user on org signup")

	// Attach relations for response building
	user.Role = *superAdminRole
	user.Organization = *org

	// Issue tokens
	claims := buildTokenClaims(user)
	pair, err := s.tokenSvc.GenerateTokenPair(claims)
	if err != nil {
		return nil, err
	}

	rt := &domain.RefreshToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: s.tokenSvc.HashToken(pair.RefreshToken),
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour).Unix(),
	}
	if err := s.rtRepo.Store(ctx, rt); err != nil {
		return nil, err
	}

	var logoURL *string
	orgResp := &domain.OrganizationResponse{
		ID:      org.ID,
		Name:    org.Name,
		LogoURL: logoURL,
	}

	return &domain.OrgSignupResponse{
		User:         buildUserResponse(user),
		Organization: orgResp,
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    pair.ExpiresIn,
	}, nil
}
