package service

import (
	"time"

	"github.com/omerrana374/gatemint/internal/domain"
)

// buildUserResponse converts a User (with preloaded Role + Organization) into the
// canonical UserWithRole response shape that Client 1 (and future clients) expect.
func buildUserResponse(u *domain.User) *domain.UserResponse {
	var phone string
	if u.Phone != nil {
		phone = *u.Phone
	}

	var lastLogin *string
	if u.LastLoginAt != nil {
		s := u.LastLoginAt.UTC().Format(time.RFC3339)
		lastLogin = &s
	}

	var roleDesc *string
	if u.Role.Description != "" {
		roleDesc = &u.Role.Description
	}

	var logoURL *string
	if u.Organization.LogoURL != "" {
		logoURL = &u.Organization.LogoURL
	}

	// Extract top-level fields stored in metadata by the migration script
	var phase *string
	if p, ok := u.Metadata["phase"]; ok && p != nil {
		if s, ok := p.(string); ok && s != "" {
			phase = &s
		}
	}
	isWhatsappConnected, _ := u.Metadata["isWhatsappConnected"].(bool)

	username := ""
	if u.Username != nil {
		username = *u.Username
	}
	return &domain.UserResponse{
		ID:                  u.ID,
		Name:                username,
		MobileNumber:        phone,
		Email:               u.Email,
		RoleID:              u.RoleID,
		OrganizationID:      u.OrganizationID,
		IsStaff:             u.IsStaff,
		IsActive:            u.IsActive,
		Phase:               phase,
		IsWhatsappConnected: isWhatsappConnected,
		LastLoginAt:         lastLogin,
		CreatedAt:           u.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:           u.UpdatedAt.UTC().Format(time.RFC3339),
		Metadata:            u.Metadata,
		Role: domain.RoleResponse{
			ID:             u.Role.ID,
			Name:           u.Role.Name,
			Level:          u.Role.Level,
			OrganizationID: u.Role.OrganizationID,
			Description:    roleDesc,
			Permissions:    u.Role.Permissions,
		},
		Organization: domain.OrganizationResponse{
			ID:          u.Organization.ID,
			Name:        u.Organization.Name,
			DisplayName: u.Organization.DisplayName,
			LogoURL:     logoURL,
		},
	}
}

// buildTokenClaims builds JWT claims from a fully-loaded User.
func buildTokenClaims(u *domain.User) *domain.TokenClaims {
	username := ""
	if u.Username != nil {
		username = *u.Username
	}
	claims := &domain.TokenClaims{
		UserID:      u.ID,
		OrgID:       u.OrganizationID,
		Username:    username,
		RoleID:      u.RoleID,
		RoleName:    u.Role.Name,
		RoleLevel:   u.Role.Level,
		Permissions: u.Role.Permissions,
		Metadata:    u.Metadata,
	}
	if u.Phone != nil {
		claims.Phone = *u.Phone
	}
	if u.Email != nil {
		claims.Email = *u.Email
	}
	return claims
}
