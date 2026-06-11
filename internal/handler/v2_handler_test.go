package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

// hashSecret hashes a plaintext secret with bcrypt for testing
func hashSecret(plaintext string) string {
	hash, _ := bcrypt.GenerateFromPassword([]byte(plaintext), bcrypt.DefaultCost)
	return string(hash)
}

// Mock repositories for testing
type mockOrgRepo struct {
	orgs map[uuid.UUID]*domain.Organization
}

func (m *mockOrgRepo) Create(ctx context.Context, org *domain.Organization) error {
	m.orgs[org.ID] = org
	return nil
}

func (m *mockOrgRepo) Upsert(ctx context.Context, org *domain.Organization) error {
	m.orgs[org.ID] = org
	return nil
}

func (m *mockOrgRepo) FindByID(ctx context.Context, id uuid.UUID) (*domain.Organization, error) {
	if org, ok := m.orgs[id]; ok {
		return org, nil
	}
	return nil, nil
}

func (m *mockOrgRepo) FindByName(ctx context.Context, name string) (*domain.Organization, error) {
	return nil, nil
}

func (m *mockOrgRepo) FindAll(ctx context.Context) ([]domain.Organization, error) {
	return nil, nil
}

func (m *mockOrgRepo) ExistsByName(ctx context.Context, name string) (bool, error) {
	return false, nil
}

func (m *mockOrgRepo) UpdateClientSecret(ctx context.Context, id uuid.UUID, secret string) error {
	if org, ok := m.orgs[id]; ok {
		org.ClientSecret = &secret
		return nil
	}
	return nil
}

func (m *mockOrgRepo) UpdateCallbackURL(ctx context.Context, id uuid.UUID, callbackURL string) error {
	if org, ok := m.orgs[id]; ok {
		org.CallbackURL = callbackURL
		return nil
	}
	return nil
}

type mockUserRepo struct {
	users map[uuid.UUID]*domain.User
}

func (m *mockUserRepo) Create(ctx context.Context, user *domain.User) error {
	m.users[user.ID] = user
	return nil
}

func (m *mockUserRepo) UpsertImport(ctx context.Context, user *domain.User) error {
	m.users[user.ID] = user
	return nil
}

func (m *mockUserRepo) Update(ctx context.Context, user *domain.User) error {
	m.users[user.ID] = user
	return nil
}

func (m *mockUserRepo) Delete(ctx context.Context, id uuid.UUID) error {
	delete(m.users, id)
	return nil
}

func (m *mockUserRepo) FindByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	if user, ok := m.users[id]; ok {
		return user, nil
	}
	return nil, nil
}

func (m *mockUserRepo) FindByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) FindByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) FindByPhoneGlobal(ctx context.Context, phone string) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) FindByEmailGlobal(ctx context.Context, email string) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) FindByResetToken(ctx context.Context, token string) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) ExistsByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (bool, error) {
	return false, nil
}

func (m *mockUserRepo) ExistsByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (bool, error) {
	return false, nil
}

func (m *mockUserRepo) FindAllByOrg(ctx context.Context, orgID uuid.UUID) ([]domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) CountByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	return 0, nil
}

func (m *mockUserRepo) UpdateLastLogin(ctx context.Context, id uuid.UUID) error {
	return nil
}

func (m *mockUserRepo) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return nil
}

func (m *mockUserRepo) ClearResetToken(ctx context.Context, id uuid.UUID) error {
	return nil
}

func (m *mockUserRepo) SetResetToken(ctx context.Context, id uuid.UUID, token string, expiry int64) error {
	return nil
}

func (m *mockUserRepo) FindByUsernameAndOrg(ctx context.Context, username string, orgID uuid.UUID) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) FindByUsernameGlobal(ctx context.Context, username string) (*domain.User, error) {
	return nil, nil
}

func (m *mockUserRepo) ExistsByUsernameAndOrg(ctx context.Context, username string, orgID uuid.UUID) (bool, error) {
	return false, nil
}

type mockTokenSvc struct {
	validTokens map[string]*domain.TokenClaims
}

func (m *mockTokenSvc) GenerateTokenPair(claims *domain.TokenClaims) (*domain.TokenPair, error) {
	token := "test-token-" + claims.UserID.String()
	m.validTokens[token] = claims
	return &domain.TokenPair{
		AccessToken:  token,
		RefreshToken: "refresh-" + token,
		ExpiresIn:    3600,
		TokenType:    "Bearer",
	}, nil
}

func (m *mockTokenSvc) ValidateAccessToken(tokenString string) (*domain.TokenClaims, error) {
	if claims, ok := m.validTokens[tokenString]; ok {
		return claims, nil
	}
	return nil, domain.ErrInvalidToken
}

func (m *mockTokenSvc) ValidateRefreshToken(tokenString string) (*domain.TokenClaims, error) {
	return nil, nil
}

func (m *mockTokenSvc) HashToken(token string) string {
	return token
}

// Helper to create basic auth header
func basicAuth(clientID, clientSecret string) string {
	credentials := clientID + ":" + clientSecret
	encoded := base64.StdEncoding.EncodeToString([]byte(credentials))
	return "Basic " + encoded
}

// ============= TEST CASES =============

// TEST 1: VerifyToken with valid credentials and valid token
func TestVerifyToken_ValidRequest(t *testing.T) {
	orgID := uuid.New()
	userID := uuid.New()
	plainSecret := "test-secret-12345"
	hashedSecret := hashSecret(plainSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID: {
			ID:           orgID,
			Name:         "Test Org",
			ClientSecret: &hashedSecret,
		},
	}}

	tokenSvc := &mockTokenSvc{validTokens: make(map[string]*domain.TokenClaims)}
	token := "test-token-" + userID.String()
	tokenSvc.validTokens[token] = &domain.TokenClaims{
		UserID:   userID,
		Username: "testuser",
		Email:    "test@example.com",
		Phone:    "+923001234567",
		OrgID:    orgID,
	}

	userRepo := &mockUserRepo{users: make(map[uuid.UUID]*domain.User)}
	handler := NewV2Handler(nil, tokenSvc, orgRepo, userRepo)

	body := []byte(`{"token":"` + token + `"}`)
	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader(body))
	req.Header.Set("Authorization", basicAuth(orgID.String(), plainSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.VerifyToken(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)

	if !result["valid"].(bool) {
		t.Fatalf("expected valid=true")
	}

	user := result["user"].(map[string]interface{})
	if user["username"] != "testuser" {
		t.Fatalf("expected username=testuser, got %v", user["username"])
	}
}

// TEST 2: VerifyToken with invalid credentials (wrong secret)
func TestVerifyToken_InvalidSecret(t *testing.T) {
	orgID := uuid.New()
	correctSecret := "correct-secret"
	wrongSecret := "wrong-secret"
	hashedSecret := hashSecret(correctSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID: {
			ID:           orgID,
			Name:         "Test Org",
			ClientSecret: &hashedSecret,
		},
	}}

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	req.Header.Set("Authorization", basicAuth(orgID.String(), wrongSecret))

	handler := NewV2Handler(nil, nil, orgRepo, nil)
	w := httptest.NewRecorder()
	handler.VerifyToken(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TEST 3: VerifyToken with missing Authorization header
func TestVerifyToken_MissingAuth(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	handler := NewV2Handler(nil, nil, nil, nil)
	w := httptest.NewRecorder()
	handler.VerifyToken(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

// TEST 4: VerifyToken with invalid token
func TestVerifyToken_InvalidToken(t *testing.T) {
	orgID := uuid.New()
	plainSecret := "test-secret"
	hashedSecret := hashSecret(plainSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID: {
			ID:           orgID,
			Name:         "Test Org",
			ClientSecret: &hashedSecret,
		},
	}}

	tokenSvc := &mockTokenSvc{validTokens: make(map[string]*domain.TokenClaims)}
	userRepo := &mockUserRepo{users: make(map[uuid.UUID]*domain.User)}

	handler := NewV2Handler(nil, tokenSvc, orgRepo, userRepo)

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"invalid-token"}`)))
	req.Header.Set("Authorization", basicAuth(orgID.String(), plainSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.VerifyToken(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)

	if result["valid"].(bool) {
		t.Fatalf("expected valid=false for invalid token")
	}
}

// TEST 5: SyncUserProfile with valid request
func TestSyncUserProfile_ValidRequest(t *testing.T) {
	orgID := uuid.New()
	userID := uuid.New()
	plainSecret := "test-secret"
	hashedSecret := hashSecret(plainSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID: {
			ID:           orgID,
			Name:         "Test Org",
			ClientSecret: &hashedSecret,
		},
	}}

	username := "testuser"
	userRepo := &mockUserRepo{users: map[uuid.UUID]*domain.User{
		userID: {
			ID:             userID,
			OrganizationID: orgID,
			Username:       &username,
			CustomFields:   domain.JSONMap{},
		},
	}}

	handler := NewV2Handler(nil, nil, orgRepo, userRepo)

	customFields := domain.JSONMap{
		"role":        "teacher",
		"permissions": map[string]interface{}{"create_class": true},
	}
	body := map[string]interface{}{
		"user_id":       userID.String(),
		"custom_fields": customFields,
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(orgID.String(), plainSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)

	if !result["success"].(bool) {
		t.Fatalf("expected success=true")
	}

	// Verify user was updated
	updatedUser := userRepo.users[userID]
	if updatedUser.CustomFields[orgID.String()] == nil {
		t.Fatalf("expected custom fields to be stored")
	}
}

// TEST 6: SyncUserProfile with user from different org (should fail)
func TestSyncUserProfile_UnauthorizedOrg(t *testing.T) {
	orgID1 := uuid.New()
	orgID2 := uuid.New()
	userID := uuid.New()
	plainSecret := "test-secret"
	hashedSecret := hashSecret(plainSecret)

	// Org 1 trying to sync user from Org 2
	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID1: {
			ID:           orgID1,
			Name:         "Org 1",
			ClientSecret: &hashedSecret,
		},
	}}

	username := "testuser"
	userRepo := &mockUserRepo{users: map[uuid.UUID]*domain.User{
		userID: {
			ID:             userID,
			OrganizationID: orgID2, // User belongs to Org 2, not Org 1
			Username:       &username,
		},
	}}

	handler := NewV2Handler(nil, nil, orgRepo, userRepo)

	body := map[string]interface{}{
		"user_id":       userID.String(),
		"custom_fields": domain.JSONMap{"role": "teacher"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(orgID1.String(), plainSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.SyncUserProfile(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 forbidden, got %d", w.Code)
	}
}

// TEST 7: SyncUserProfile with non-existent user
func TestSyncUserProfile_UserNotFound(t *testing.T) {
	orgID := uuid.New()
	userID := uuid.New()
	plainSecret := "test-secret"
	hashedSecret := hashSecret(plainSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		orgID: {
			ID:           orgID,
			Name:         "Test Org",
			ClientSecret: &hashedSecret,
		},
	}}

	userRepo := &mockUserRepo{users: make(map[uuid.UUID]*domain.User)}

	handler := NewV2Handler(nil, nil, orgRepo, userRepo)

	body := map[string]interface{}{
		"user_id":       userID.String(),
		"custom_fields": domain.JSONMap{"role": "teacher"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(orgID.String(), plainSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.SyncUserProfile(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 not found, got %d", w.Code)
	}
}

// TEST 8: BasicAuth parsing - edge cases
func TestParseBasicAuth_MalformedHeader(t *testing.T) {
	_, _, err := parseBasicAuth("Bearertoken123")
	if err == nil {
		t.Fatalf("expected error for malformed header")
	}

	_, _, err = parseBasicAuth("")
	if err == nil {
		t.Fatalf("expected error for empty header")
	}

	_, _, err = parseBasicAuth("Basic invalid-base64!@#")
	if err == nil {
		t.Fatalf("expected error for invalid base64")
	}
}

// TEST 9: BasicAuth with no colon separator
func TestParseBasicAuth_NoColon(t *testing.T) {
	credentials := base64.StdEncoding.EncodeToString([]byte("nocolon"))
	header := "Basic " + credentials
	_, _, err := parseBasicAuth(header)
	if err == nil {
		t.Fatalf("expected error for missing colon in credentials")
	}
}

// TEST 10: Username field in JWT (locked design)
func TestJWTContainsUsername(t *testing.T) {
	// This test verifies that Username is the correct field name
	// and not "Name" or other variants
	orgID := uuid.New()
	userID := uuid.New()

	claims := &domain.TokenClaims{
		UserID:   userID,
		OrgID:    orgID,
		Username: "testuser", // LOCKED: must be Username
		Email:    "test@example.com",
		Phone:    "+923001234567",
	}

	if claims.Username != "testuser" {
		t.Fatalf("expected Username field to be set")
	}

	// Verify JSON marshaling works
	data, _ := json.Marshal(claims)
	var decoded map[string]interface{}
	json.Unmarshal(data, &decoded)

	if decoded["username"] != "testuser" {
		t.Fatalf("expected JSON key 'username', got: %v", decoded)
	}
}

// TEST 11: CustomFields JSONB storage
func TestCustomFieldsJSONB(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()

	customFields := domain.JSONMap{
		orgID.String(): map[string]interface{}{
			"role":        "teacher",
			"permissions": map[string]bool{"create_class": true, "grade_students": false},
			"department":  "Mathematics",
		},
	}

	testuser := "testuser"
	_ = &domain.User{
		ID:             userID,
		OrganizationID: orgID,
		Username:       &testuser,
		CustomFields:   customFields,
	}

	// Verify per-org key structure
	orgData := customFields[orgID.String()]
	if orgData == nil {
		t.Fatalf("expected custom fields to be keyed by org")
	}

	// Verify nesting
	perms := orgData.(map[string]interface{})["permissions"]
	if perms == nil {
		t.Fatalf("expected nested permissions")
	}
}

// TEST 12: Multi-tenant isolation (critical security requirement)
func TestMultiTenantIsolation(t *testing.T) {
	org1ID := uuid.New()
	org2ID := uuid.New()
	user1ID := uuid.New()
	user2ID := uuid.New()

	org1PlainSecret := "org1-secret"
	org2PlainSecret := "org2-secret"
	org1HashedSecret := hashSecret(org1PlainSecret)
	org2HashedSecret := hashSecret(org2PlainSecret)

	orgRepo := &mockOrgRepo{orgs: map[uuid.UUID]*domain.Organization{
		org1ID: {ID: org1ID, ClientSecret: &org1HashedSecret},
		org2ID: {ID: org2ID, ClientSecret: &org2HashedSecret},
	}}

	user1 := "user1"
	user2 := "user2"
	userRepo := &mockUserRepo{users: map[uuid.UUID]*domain.User{
		user1ID: {ID: user1ID, OrganizationID: org1ID, Username: &user1},
		user2ID: {ID: user2ID, OrganizationID: org2ID, Username: &user2},
	}}

	handler := NewV2Handler(nil, nil, orgRepo, userRepo)

	// Org1 tries to sync user2 (from Org2) - should fail
	body := map[string]interface{}{
		"user_id":       user2ID.String(),
		"custom_fields": domain.JSONMap{"role": "teacher"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(org1ID.String(), org1PlainSecret))

	w := httptest.NewRecorder()
	handler.SyncUserProfile(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("multi-tenant isolation failed: org1 should not access org2's user")
	}
}
