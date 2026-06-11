package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/crypto"
	"github.com/omerrana374/gatemint/pkg/phone"
	"gorm.io/gorm"
)

type adminService struct {
	adminRepo  domain.PlatformAdminRepository
	orgRepo    domain.OrganizationRepository
	userRepo   domain.UserRepository
	roleRepo   domain.RoleRepository
	tokenSvc   domain.TokenService
	phoneStrat phone.Strategy
	bcryptCost int
}

func NewAdminService(
	adminRepo domain.PlatformAdminRepository,
	orgRepo domain.OrganizationRepository,
	userRepo domain.UserRepository,
	roleRepo domain.RoleRepository,
	tokenSvc domain.TokenService,
	phoneStrat phone.Strategy,
	bcryptCost int,
) domain.AdminService {
	return &adminService{
		adminRepo:  adminRepo,
		orgRepo:    orgRepo,
		userRepo:   userRepo,
		roleRepo:   roleRepo,
		tokenSvc:   tokenSvc,
		phoneStrat: phoneStrat,
		bcryptCost: bcryptCost,
	}
}

func (s *adminService) Login(ctx context.Context, email, password string) (*domain.AdminLoginResponse, error) {
	admin, err := s.adminRepo.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}

	if !crypto.CheckPassword(admin.PasswordHash, password) {
		return nil, domain.ErrInvalidCredentials
	}

	// Platform admin JWT — no org, no role, IsPlatformAdmin=true
	claims := &domain.TokenClaims{
		UserID:          admin.ID,
		Username:        admin.Name,
		Email:           admin.Email,
		IsPlatformAdmin: true,
	}

	pair, err := s.tokenSvc.GenerateTokenPair(claims)
	if err != nil {
		return nil, err
	}

	resp := &domain.AdminLoginResponse{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresIn:    pair.ExpiresIn,
	}
	resp.Admin.ID = admin.ID
	resp.Admin.Name = admin.Name
	resp.Admin.Email = admin.Email

	return resp, nil
}

func (s *adminService) ListOrganizations(ctx context.Context) ([]domain.AdminOrgSummary, error) {
	orgs, err := s.orgRepo.FindAll(ctx)
	if err != nil {
		return nil, err
	}

	summaries := make([]domain.AdminOrgSummary, 0, len(orgs))
	for _, org := range orgs {
		count, _ := s.userRepo.CountByOrg(ctx, org.ID)
		sum := domain.AdminOrgSummary{
			ID:        org.ID,
			Name:      org.Name,
			IsActive:  org.IsActive,
			UserCount: count,
			CreatedAt: org.CreatedAt.UTC().Format(time.RFC3339),
		}
		if org.DisplayName != "" {
			sum.DisplayName = org.DisplayName
		}
		if org.LogoURL != "" {
			sum.LogoURL = org.LogoURL
		}
		summaries = append(summaries, sum)
	}
	return summaries, nil
}

func (s *adminService) ImportOrg(ctx context.Context, orgID uuid.UUID, req *domain.ImportOrgRequest) (*domain.ImportOrgResponse, error) {
	resp := &domain.ImportOrgResponse{}

	// Upsert org if name provided
	if req.OrgName != "" {
		org := &domain.Organization{
			ID:          orgID,
			Name:        req.OrgName,
			DisplayName: req.OrgDisplayName,
			LogoURL:     req.OrgLogoURL,
			IsActive:    true,
			Metadata:    domain.JSONMap{},
		}
		if err := s.orgRepo.Upsert(ctx, org); err != nil {
			return nil, fmt.Errorf("upsert org: %w", err)
		}
	}

	// Upsert roles first — users reference them by ID
	for _, ri := range req.Roles {
		if ri.ID == (uuid.UUID{}) || ri.Name == "" {
			resp.Errors = append(resp.Errors, fmt.Sprintf("role skipped: id and name are required (got name=%q)", ri.Name))
			continue
		}
		if ri.Permissions == nil {
			ri.Permissions = domain.PermissionMap{}
		}
		now := time.Now()
		role := &domain.Role{
			ID:             ri.ID,
			OrganizationID: orgID,
			Name:           ri.Name,
			Level:          ri.Level,
			Permissions:    ri.Permissions,
			Description:    ri.Description,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := s.roleRepo.Upsert(ctx, role); err != nil {
			resp.Errors = append(resp.Errors, fmt.Sprintf("role %q (%s): %v", ri.Name, ri.ID, err))
			continue
		}
		resp.RolesImported++
	}

	// Upsert users
	for _, ui := range req.Users {
		if ui.ID == (uuid.UUID{}) || ui.Username == "" || ui.PasswordHash == "" {
			resp.Errors = append(resp.Errors, fmt.Sprintf("user skipped: id, username, and passwordHash are required (got username=%q)", ui.Username))
			continue
		}

		// Normalize phone — apply configured strategy (handles +92, 0092, 03... etc.)
		mobileNumber := ui.MobileNumber
		if mobileNumber != "" {
			if normalized, err := phone.Normalize(mobileNumber, s.phoneStrat); err == nil {
				mobileNumber = normalized
			}
			// If normalization fails (e.g. non-PK format), store as-is — don't drop the user
		}

		now := time.Now()
		createdAt := now
		if ui.CreatedAt != nil {
			createdAt = *ui.CreatedAt
		}

		metadata := ui.Metadata
		if metadata == nil {
			metadata = domain.JSONMap{}
		}

		roleID := ui.RoleID
		user := &domain.User{
			ID:             ui.ID,
			OrganizationID: orgID,
			RoleID:         &roleID,
			Username:       &ui.Username,
			PasswordHash:   &ui.PasswordHash,
			IsActive:       ui.IsActive,
			IsStaff:        ui.IsStaff,
			ConsentGivenAt: ui.ConsentGivenAt,
			LastLoginAt:    ui.LastLoginAt,
			Metadata:       metadata,
			CreatedAt:      createdAt,
			UpdatedAt:      now,
		}
		if mobileNumber != "" {
			user.Phone = &mobileNumber
		}
		if ui.Email != "" {
			user.Email = &ui.Email
		}

		if err := s.userRepo.UpsertImport(ctx, user); err != nil {
			resp.Errors = append(resp.Errors, fmt.Sprintf("user %q (%s): %v", ui.Username, ui.ID, err))
			continue
		}
		resp.UsersImported++
	}

	return resp, nil
}

func (s *adminService) CreateOrganization(ctx context.Context, req *domain.CreateOrgRequest) (*domain.OrganizationResponse, bool, error) {
	// Check if org already exists by ID
	existing, err := s.orgRepo.FindByID(ctx, req.ID)
	if err == nil && existing != nil {
		// Already exists — return 200 (idempotent)
		resp := &domain.OrganizationResponse{
			ID:          existing.ID,
			Name:        existing.Name,
			DisplayName: existing.DisplayName,
		}
		if existing.LogoURL != "" {
			resp.LogoURL = &existing.LogoURL
		}
		return resp, false, nil
	}

	org := &domain.Organization{
		ID:       req.ID,
		Name:     req.Name,
		IsActive: true,
		Metadata: domain.JSONMap{},
	}
	if err := s.orgRepo.Upsert(ctx, org); err != nil {
		return nil, false, fmt.Errorf("create org: %w", err)
	}

	return &domain.OrganizationResponse{
		ID:   org.ID,
		Name: org.Name,
	}, true, nil
}

func (s *adminService) CreateRole(ctx context.Context, req *domain.CreateRoleRequest) (*domain.RoleResponse, bool, error) {
	// Check if role already exists by ID
	existing, err := s.roleRepo.FindByID(ctx, req.ID)
	if err == nil && existing != nil {
		// Already exists — return 200 (idempotent)
		return &domain.RoleResponse{
			ID:             existing.ID,
			Name:           existing.Name,
			Level:          existing.Level,
			OrganizationID: existing.OrganizationID,
			Description:    &existing.Description,
			Permissions:    existing.Permissions,
		}, false, nil
	}

	// Verify org exists
	_, err = s.orgRepo.FindByID(ctx, req.OrganizationID)
	if err != nil {
		return nil, false, domain.ErrOrgNotFound
	}

	if req.Permissions == nil {
		req.Permissions = domain.PermissionMap{}
	}

	now := time.Now()
	role := &domain.Role{
		ID:             req.ID,
		OrganizationID: req.OrganizationID,
		Name:           req.Name,
		Level:          req.Level,
		Description:    req.Description,
		Permissions:    req.Permissions,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.roleRepo.Upsert(ctx, role); err != nil {
		return nil, false, fmt.Errorf("create role: %w", err)
	}

	return &domain.RoleResponse{
		ID:             role.ID,
		Name:           role.Name,
		Level:          role.Level,
		OrganizationID: role.OrganizationID,
		Description:    &role.Description,
		Permissions:    role.Permissions,
	}, true, nil
}

func (s *adminService) ListOrgUsers(ctx context.Context, orgID uuid.UUID) ([]domain.AdminUserSummary, error) {
	users, err := s.userRepo.FindAllByOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}

	summaries := make([]domain.AdminUserSummary, 0, len(users))
	for _, u := range users {
		username := ""
		if u.Username != nil {
			username = *u.Username
		}
		sum := domain.AdminUserSummary{
			ID:        u.ID,
			Username:  username,
			RoleName:  u.Role.Name,
			RoleLevel: u.Role.Level,
			IsActive:  u.IsActive,
			IsStaff:   u.IsStaff,
			CreatedAt: u.CreatedAt.UTC().Format(time.RFC3339),
		}
		if u.Phone != nil {
			sum.Phone = *u.Phone
		}
		if u.Email != nil {
			sum.Email = *u.Email
		}
		if u.LastLoginAt != nil {
			sum.LastLoginAt = u.LastLoginAt.UTC().Format(time.RFC3339)
		}
		summaries = append(summaries, sum)
	}
	return summaries, nil
}

func (s *adminService) CreateUser(ctx context.Context, req *domain.AdminCreateUserRequest) (*domain.UserResponse, error) {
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
	if req.OrganizationID == (uuid.UUID{}) {
		return nil, fmt.Errorf("organizationId is required")
	}

	// Verify org exists
	org, err := s.orgRepo.FindByID(ctx, req.OrganizationID)
	if err != nil {
		return nil, domain.ErrOrgNotFound
	}

	// Validate role belongs to this org (if role is provided)
	var role *domain.Role
	if req.RoleID != nil {
		var err error
		role, err = s.roleRepo.FindByID(ctx, *req.RoleID)
		if err != nil {
			return nil, fmt.Errorf("role not found")
		}
		if role.OrganizationID != req.OrganizationID {
			return nil, fmt.Errorf("role does not belong to this organization")
		}
	}

	if req.MobileNumber != "" {
		normalized, nerr := phone.Normalize(req.MobileNumber, s.phoneStrat)
		if nerr != nil {
			return nil, nerr
		}
		req.MobileNumber = normalized
		if exists, err := s.userRepo.ExistsByPhoneAndOrg(ctx, normalized, req.OrganizationID); err != nil {
			return nil, err
		} else if exists {
			return nil, domain.ErrUserAlreadyExists
		}
	}

	if req.Email != "" {
		if exists, err := s.userRepo.ExistsByEmailAndOrg(ctx, req.Email, req.OrganizationID); err != nil {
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
		OrganizationID: req.OrganizationID,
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

	if role != nil {
		user.Role = *role
	}
	user.Organization = *org

	return buildUserResponse(user), nil
}
