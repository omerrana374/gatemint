package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/orenda/auth-service/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

type V2Handler struct {
	authSvc domain.AuthService
	tokenSvc domain.TokenService
	orgRepo domain.OrganizationRepository
	userRepo domain.UserRepository
}

func NewV2Handler(authSvc domain.AuthService, tokenSvc domain.TokenService, orgRepo domain.OrganizationRepository, userRepo domain.UserRepository) *V2Handler {
	return &V2Handler{authSvc: authSvc, tokenSvc: tokenSvc, orgRepo: orgRepo, userRepo: userRepo}
}

// parseBasicAuth extracts client_id and client_secret from Authorization header
func parseBasicAuth(authHeader string) (clientID, clientSecret string, err error) {
	if authHeader == "" {
		return "", "", errors.New("missing Authorization header")
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || parts[0] != "Basic" {
		return "", "", errors.New("invalid Authorization header format")
	}

	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", errors.New("invalid base64 encoding")
	}

	creds := strings.SplitN(string(decoded), ":", 2)
	if len(creds) != 2 {
		return "", "", errors.New("invalid credentials format")
	}

	return creds[0], creds[1], nil
}

// POST /api/verify-token
// Backend-to-backend endpoint. Clients call this to verify JWT tokens.
// Requires HTTP Basic Auth with client_id:client_secret
func (h *V2Handler) VerifyToken(w http.ResponseWriter, r *http.Request) {
	// Extract client credentials from Authorization header
	authHeader := r.Header.Get("Authorization")
	clientID, clientSecret, err := parseBasicAuth(authHeader)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid Authorization header")
		return
	}

	// Verify client credentials
	orgID, err := uuid.Parse(clientID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid client ID")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil || org == nil || org.ClientSecret == nil {
		writeError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Verify hashed client secret with bcrypt
	if err := bcrypt.CompareHashAndPassword([]byte(*org.ClientSecret), []byte(clientSecret)); err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Parse request body
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		writeError(w, http.StatusBadRequest, "token is required")
		return
	}

	// Verify JWT token
	claims, err := h.tokenSvc.ValidateAccessToken(req.Token)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid": false,
			"error": "Token invalid or expired",
		})
		return
	}

	// Return verified user info
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid":      true,
		"expires_at": claims.Exp,
		"user": map[string]interface{}{
			"id":       claims.UserID.String(),
			"username": claims.Username,
			"email":    claims.Email,
			"phone":    claims.Phone,
		},
	})
}

// POST /api/sync-user-profile
// Sync enriched user data (custom fields) back to Taleemabad.
// Clients call this after enriching the user with custom fields.
// Requires HTTP Basic Auth with client_id:client_secret
func (h *V2Handler) SyncUserProfile(w http.ResponseWriter, r *http.Request) {
	// Extract client credentials from Authorization header
	authHeader := r.Header.Get("Authorization")
	clientID, clientSecret, err := parseBasicAuth(authHeader)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid Authorization header")
		return
	}

	// Verify client credentials
	orgID, err := uuid.Parse(clientID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid client ID")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil || org == nil || org.ClientSecret == nil {
		writeError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Verify hashed client secret with bcrypt
	if err := bcrypt.CompareHashAndPassword([]byte(*org.ClientSecret), []byte(clientSecret)); err != nil {
		writeError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	// Parse request body
	var req struct {
		UserID       string      `json:"user_id"`
		CustomFields domain.JSONMap `json:"custom_fields"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" {
		writeError(w, http.StatusBadRequest, "user_id and custom_fields are required")
		return
	}

	// Parse user_id
	userID, err := uuid.Parse(req.UserID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user_id format")
		return
	}

	// Fetch user
	user, err := h.userRepo.FindByID(r.Context(), userID)
	if err != nil || user == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	// Verify user belongs to requesting organization
	if user.OrganizationID != orgID {
		writeError(w, http.StatusForbidden, "user does not belong to this organization")
		return
	}

	// Update custom fields (store under org key in JSONB)
	if user.CustomFields == nil {
		user.CustomFields = domain.JSONMap{}
	}
	user.CustomFields[orgID.String()] = req.CustomFields

	// Save user
	if err := h.userRepo.Update(r.Context(), user); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sync profile")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
	})
}
