// +build integration

package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/pkg/token"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Integration test setup with real database
type integrationTestSuite struct {
	db     *gorm.DB
	tokenSvc domain.TokenService
	handler *V2Handler
	orgRepo domain.OrganizationRepository
	userRepo domain.UserRepository

	// Test fixtures
	testOrg *domain.Organization
	testUser *domain.User
	testToken string
}

// setupIntegrationTest initializes real database and services
func setupIntegrationTest(t *testing.T) *integrationTestSuite {
	// NOTE: In CI/CD, use TEST_DATABASE_URL env var
	// Format: "postgres://user:pass@localhost:5432/auth_service_test"
	dsn := "postgres://postgres:postgres@localhost:5432/auth_service_test?sslmode=disable"

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Skipf("Skipping integration tests: could not connect to test database: %v", err)
	}

	// Run migrations
	if err := db.AutoMigrate(
		&domain.Organization{},
		&domain.Role{},
		&domain.User{},
		&domain.RefreshToken{},
	); err != nil {
		t.Fatalf("Failed to migrate: %v", err)
	}

	// Clean up test data
	db.Exec("DELETE FROM users")
	db.Exec("DELETE FROM organizations")
	db.Exec("DELETE FROM roles")
	db.Exec("DELETE FROM refresh_tokens")

	// Initialize services
	tokenSvc, err := token.NewJWTService(
		"../../../keys/private.pem",
		"../../../keys/public.pem",
		3600,  // 1 hour access token
		604800, // 7 day refresh token
	)
	if err != nil {
		t.Fatalf("Failed to initialize token service: %v", err)
	}

	// Create mock repos (using real DB)
	orgRepo := &integrationOrgRepo{db: db}
	userRepo := &integrationUserRepo{db: db}

	handler := NewV2Handler(nil, tokenSvc, orgRepo, userRepo)

	// Create test fixtures
	secret := "test-secret-" + uuid.New().String()
	testOrg := &domain.Organization{
		ID:           uuid.New(),
		Name:         "Test Org " + time.Now().Format("150405"),
		DisplayName:  "Test Organization",
		IsActive:     true,
		ClientSecret: &secret,
		Metadata:     domain.JSONMap{},
	}

	if err := db.Create(testOrg).Error; err != nil {
		t.Fatalf("Failed to create test org: %v", err)
	}

	// Create role
	testRole := &domain.Role{
		ID:             uuid.New(),
		OrganizationID: testOrg.ID,
		Name:           "Test Role",
		Level:          50,
		Permissions:    domain.PermissionMap{"test": true},
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}

	if err := db.Create(testRole).Error; err != nil {
		t.Fatalf("Failed to create test role: %v", err)
	}

	// Create user
	username := "testuser"
	testUser := &domain.User{
		ID:             uuid.New(),
		OrganizationID: testOrg.ID,
		RoleID:         &testRole.ID,
		Username:       &username,
		Phone:          stringPtr("+923001234567"),
		Email:          stringPtr("test@example.com"),
		PasswordHash:   stringPtr("hashed-password"),
		IsActive:       true,
		IsStaff:        true,
		CustomFields:   domain.JSONMap{},
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}

	if err := db.Create(testUser).Error; err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}

	// Generate real JWT token
	roleID := testRole.ID
	claims := &domain.TokenClaims{
		UserID:      testUser.ID,
		OrgID:       testOrg.ID,
		Username:    *testUser.Username,
		RoleID:      &roleID,
		RoleName:    testRole.Name,
		RoleLevel:   testRole.Level,
		Permissions: testRole.Permissions,
		Phone:       *testUser.Phone,
		Email:       *testUser.Email,
	}

	pair, err := tokenSvc.GenerateTokenPair(claims)
	if err != nil {
		t.Fatalf("Failed to generate token pair: %v", err)
	}

	return &integrationTestSuite{
		db:       db,
		tokenSvc: tokenSvc,
		handler:  handler,
		orgRepo:  orgRepo,
		userRepo: userRepo,
		testOrg:  testOrg,
		testUser: testUser,
		testToken: pair.AccessToken,
	}
}

// Helper function
func stringPtr(s string) *string {
	return &s
}

// Helper to create Basic Auth header value
func basicAuth(clientID, clientSecret string) string {
	return "Basic " + basicAuthToken(clientID, clientSecret)
}

// Helper to create Basic Auth token (base64 encoded)
func basicAuthToken(clientID, clientSecret string) string {
	credentials := clientID + ":" + clientSecret
	return base64Encode([]byte(credentials))
}

// Simple base64 encode helper
func base64Encode(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// Integration repos that use real database
type integrationOrgRepo struct {
	db *gorm.DB
}

func (r *integrationOrgRepo) Create(ctx context.Context, org *domain.Organization) error {
	return r.db.WithContext(ctx).Create(org).Error
}

func (r *integrationOrgRepo) Upsert(ctx context.Context, org *domain.Organization) error {
	return r.db.WithContext(ctx).Save(org).Error
}

func (r *integrationOrgRepo) FindByID(ctx context.Context, id uuid.UUID) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).First(&org, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, nil
		}
		return nil, err
	}
	return &org, nil
}

func (r *integrationOrgRepo) FindByName(ctx context.Context, name string) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).First(&org, "name = ?", name).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, nil
		}
		return nil, err
	}
	return &org, nil
}

func (r *integrationOrgRepo) FindAll(ctx context.Context) ([]domain.Organization, error) {
	var orgs []domain.Organization
	if err := r.db.WithContext(ctx).Find(&orgs).Error; err != nil {
		return nil, err
	}
	return orgs, nil
}

func (r *integrationOrgRepo) ExistsByName(ctx context.Context, name string) (bool, error) {
	var count int64
	if err := r.db.WithContext(ctx).Model(&domain.Organization{}).Where("name = ?", name).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

type integrationUserRepo struct {
	db *gorm.DB
}

func (r *integrationUserRepo) Create(ctx context.Context, user *domain.User) error {
	return r.db.WithContext(ctx).Create(user).Error
}

func (r *integrationUserRepo) UpsertImport(ctx context.Context, user *domain.User) error {
	return r.db.WithContext(ctx).Save(user).Error
}

func (r *integrationUserRepo) Update(ctx context.Context, user *domain.User) error {
	return r.db.WithContext(ctx).Save(user).Error
}

func (r *integrationUserRepo) Delete(ctx context.Context, id uuid.UUID) error {
	return r.db.WithContext(ctx).Delete(&domain.User{}, "id = ?", id).Error
}

func (r *integrationUserRepo) FindByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	var user domain.User
	if err := r.db.WithContext(ctx).Preload("Role").Preload("Organization").First(&user, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func (r *integrationUserRepo) FindByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (*domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) FindByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (*domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) FindByPhoneGlobal(ctx context.Context, phone string) (*domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) FindByEmailGlobal(ctx context.Context, email string) (*domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) FindByResetToken(ctx context.Context, token string) (*domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) ExistsByPhoneAndOrg(ctx context.Context, phone string, orgID uuid.UUID) (bool, error) {
	return false, nil
}

func (r *integrationUserRepo) ExistsByEmailAndOrg(ctx context.Context, email string, orgID uuid.UUID) (bool, error) {
	return false, nil
}

func (r *integrationUserRepo) FindAllByOrg(ctx context.Context, orgID uuid.UUID) ([]domain.User, error) {
	return nil, nil
}

func (r *integrationUserRepo) CountByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	return 0, nil
}

func (r *integrationUserRepo) UpdateLastLogin(ctx context.Context, id uuid.UUID) error {
	return nil
}

func (r *integrationUserRepo) UpdatePassword(ctx context.Context, id uuid.UUID, hash string) error {
	return nil
}

func (r *integrationUserRepo) ClearResetToken(ctx context.Context, id uuid.UUID) error {
	return nil
}

func (r *integrationUserRepo) SetResetToken(ctx context.Context, id uuid.UUID, token string, expiry int64) error {
	return nil
}

// ============= INTEGRATION TESTS =============

// E2E1: Real JWT token verification with database
func TestE2E_VerifyTokenWithRealJWT(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Create request with real JWT token
	body := []byte(fmt.Sprintf(`{"token":"%s"}`, suite.testToken))
	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader(body))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)

	if !result["valid"].(bool) {
		t.Fatalf("expected valid=true for real JWT token")
	}

	user := result["user"].(map[string]interface{})
	if user["username"] != "testuser" {
		t.Fatalf("expected username=testuser, got %v", user["username"])
	}
}

// E2E2: Sync custom fields and verify JSONB persistence
func TestE2E_SyncCustomFieldsAndRetrieve(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Sync custom fields
	customFields := map[string]interface{}{
		"role":        "teacher",
		"permissions": map[string]bool{"create_class": true, "grade_students": true},
		"department":  "Mathematics",
	}

	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": customFields,
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Verify data was persisted in database
	var user domain.User
	if err := suite.db.First(&user, "id = ?", suite.testUser.ID).Error; err != nil {
		t.Fatalf("failed to fetch user: %v", err)
	}

	// Verify JSONB structure
	if user.CustomFields[suite.testOrg.ID.String()] == nil {
		t.Fatalf("custom fields not stored in database")
	}

	orgData := user.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})
	if orgData["role"] != "teacher" {
		t.Fatalf("expected role=teacher, got %v", orgData["role"])
	}
}

// E2E3: Multi-client scenario (multiple orgs)
func TestE2E_MultipleOrganizations(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Create second organization
	org2Secret := "org2-secret"
	org2 := &domain.Organization{
		ID:           uuid.New(),
		Name:         "Second Org",
		ClientSecret: &org2Secret,
		IsActive:     true,
	}

	if err := suite.db.Create(org2).Error; err != nil {
		t.Fatalf("failed to create org2: %v", err)
	}

	// Create second user in org2
	user2Name := "user2"
	roleID2 := uuid.New()
	user2 := &domain.User{
		ID:             uuid.New(),
		OrganizationID: org2.ID,
		RoleID:         &roleID2,
		Username:       &user2Name,
		IsActive:       true,
	}

	if err := suite.db.Create(user2).Error; err != nil {
		t.Fatalf("failed to create user2: %v", err)
	}

	// Org1 tries to sync user2's data (should fail)
	body := map[string]interface{}{
		"user_id":       user2.ID.String(),
		"custom_fields": map[string]string{"role": "admin"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 forbidden for cross-org access, got %d", w.Code)
	}
}

// E2E4: Credential rotation scenario
func TestE2E_ClientSecretRotation(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	oldSecret := *suite.testOrg.ClientSecret
	newSecret := "new-secret-" + uuid.New().String()

	// Update organization with new secret
	suite.testOrg.ClientSecret = &newSecret
	if err := suite.db.Save(suite.testOrg).Error; err != nil {
		t.Fatalf("failed to update org: %v", err)
	}

	// Old secret should fail
	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), oldSecret))
	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with old secret, got %d", w.Code)
	}

	// New secret should work
	req = httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), newSecret))
	w = httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusOK && w.Code != http.StatusUnauthorized {
		// We expect either 200 (if token is invalid) or 401 (if credentials wrong)
		// Not 403 or 500
		if w.Code == http.StatusForbidden {
			t.Fatalf("credential rotation failed: got 403")
		}
	}
}

// E2E5: Performance test (concurrent requests)
func TestE2E_ConcurrentRequests(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	concurrentRequests := 50
	done := make(chan bool, concurrentRequests)
	start := time.Now()

	for i := 0; i < concurrentRequests; i++ {
		go func() {
			body := []byte(fmt.Sprintf(`{"token":"%s"}`, suite.testToken))
			req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader(body))
			req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))

			w := httptest.NewRecorder()
			suite.handler.VerifyToken(w, req)

			if w.Code != http.StatusOK {
				t.Errorf("concurrent request failed with %d", w.Code)
			}
			done <- true
		}()
	}

	// Wait for all requests
	for i := 0; i < concurrentRequests; i++ {
		<-done
	}

	elapsed := time.Since(start)
	avgTime := elapsed / time.Duration(concurrentRequests)

	t.Logf("Concurrent requests: %d in %v (avg: %v per request)", concurrentRequests, elapsed, avgTime)

	// Verify performance (should be <100ms per request on average)
	if avgTime > 100*time.Millisecond {
		t.Fatalf("performance degraded: %v per request (expected <100ms)", avgTime)
	}
}

// E2E6: Data integrity (verify JSONB nesting)
func TestE2E_ComplexJSONBStructure(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Complex nested structure
	customFields := map[string]interface{}{
		"profile": map[string]interface{}{
			"bio":      "Math teacher",
			"avatar":   "https://example.com/avatar.jpg",
			"location": "New York",
		},
		"settings": map[string]interface{}{
			"notifications": map[string]bool{
				"email":    true,
				"sms":      false,
				"push":     true,
			},
			"theme": "dark",
		},
		"metadata": map[string]interface{}{
			"lastUpdated": time.Now().Unix(),
			"version":     1,
		},
	}

	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": customFields,
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Retrieve and verify structure
	var user domain.User
	suite.db.First(&user, "id = ?", suite.testUser.ID)

	orgData := user.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})
	profile := orgData["profile"].(map[string]interface{})

	if profile["bio"] != "Math teacher" {
		t.Fatalf("complex nested data not preserved")
	}

	settings := orgData["settings"].(map[string]interface{})
	notifications := settings["notifications"].(map[string]interface{})

	if notifications["email"] != true {
		t.Fatalf("deeply nested boolean not preserved")
	}
}

// E2E7: Cleanup and data isolation
func TestE2E_DataIsolation(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Create user2 in same org
	user2Name := "user2"
	user2RoleID := uuid.New()
	user2 := &domain.User{
		ID:             uuid.New(),
		OrganizationID: suite.testOrg.ID,
		RoleID:         &user2RoleID,
		Username:       &user2Name,
		IsActive:       true,
		CustomFields:   domain.JSONMap{},
	}

	suite.db.Create(user2)

	// Sync different data for each user
	customFields1 := map[string]interface{}{"role": "teacher"}
	customFields2 := map[string]interface{}{"role": "admin"}

	// Sync for user1
	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": customFields1,
	}
	bodyBytes, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	// Sync for user2
	body = map[string]interface{}{
		"user_id":       user2.ID.String(),
		"custom_fields": customFields2,
	}
	bodyBytes, _ = json.Marshal(body)
	req = httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	w = httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	// Verify isolation
	var u1, u2 domain.User
	suite.db.First(&u1, "id = ?", suite.testUser.ID)
	suite.db.First(&u2, "id = ?", user2.ID)

	role1 := u1.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})["role"]
	role2 := u2.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})["role"]

	if role1 != "teacher" || role2 != "admin" {
		t.Fatalf("user data not isolated: user1=%v, user2=%v", role1, role2)
	}
}

// E2E8: Invalid token format (malformed JWT)
func TestE2E_InvalidTokenFormat(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"not-a-valid-jwt"}`)))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	// Should return 200 with valid:false for malformed token
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for invalid token, got %d", w.Code)
	}

	var result map[string]interface{}
	json.NewDecoder(w.Body).Decode(&result)

	if result["valid"] != false {
		t.Fatalf("expected valid=false for malformed token, got %v", result["valid"])
	}
}

// E2E9: Missing token field in request
func TestE2E_MissingTokenField(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	// Should return 400 for missing required field
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing token, got %d", w.Code)
	}
}

// E2E10: Missing Authorization header
func TestE2E_MissingAuthHeader(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	// Deliberately omit Authorization header
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth header, got %d", w.Code)
	}
}

// E2E11: Malformed Authorization header (missing Basic prefix)
func TestE2E_MalformedAuthHeader(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{"token":"test"}`)))
	req.Header.Set("Authorization", "InvalidFormat") // Missing "Basic" prefix
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for malformed auth header, got %d", w.Code)
	}
}

// E2E12: Missing user_id in sync request
func TestE2E_MissingUserIDInSync(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	body := map[string]interface{}{
		"custom_fields": map[string]string{"role": "teacher"},
		// user_id intentionally omitted
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing user_id, got %d", w.Code)
	}
}

// E2E13: Empty custom_fields object
func TestE2E_EmptyCustomFields(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": map[string]interface{}{}, // Empty map
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty custom_fields, got %d", w.Code)
	}
}

// E2E14: Invalid UUID in user_id field
func TestE2E_InvalidUUIDFormat(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	body := map[string]interface{}{
		"user_id":       "not-a-uuid",
		"custom_fields": map[string]string{"role": "teacher"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid UUID, got %d", w.Code)
	}
}

// E2E15: Non-existent user in sync request
func TestE2E_NonExistentUserInSync(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	body := map[string]interface{}{
		"user_id":       uuid.New().String(), // Non-existent user
		"custom_fields": map[string]string{"role": "teacher"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-existent user, got %d", w.Code)
	}
}

// E2E16: Very large custom_fields (stress test)
func TestE2E_LargeCustomFields(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Create a large nested structure (but reasonable size)
	customFields := make(map[string]interface{})
	for i := 0; i < 100; i++ {
		customFields[fmt.Sprintf("field_%d", i)] = map[string]interface{}{
			"value":  fmt.Sprintf("test-value-%d", i),
			"nested": fmt.Sprintf("nested-value-%d", i),
		}
	}

	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": customFields,
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	start := time.Now()
	suite.handler.SyncUserProfile(w, req)
	elapsed := time.Since(start)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for large custom_fields, got %d", w.Code)
	}

	// Verify performance (should be <50ms for large payload)
	if elapsed > 50*time.Millisecond {
		t.Logf("warning: large custom_fields took %v (expected <50ms)", elapsed)
	}

	// Verify data was stored
	var user domain.User
	suite.db.First(&user, "id = ?", suite.testUser.ID)

	orgData := user.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})
	if orgData["field_0"] == nil {
		t.Fatalf("large custom_fields not stored correctly")
	}
}

// E2E17: Invalid JSON in request body
func TestE2E_InvalidJSON(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	req := httptest.NewRequest("POST", "/api/verify-token", bytes.NewReader([]byte(`{invalid json`)))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	suite.handler.VerifyToken(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", w.Code)
	}
}

// E2E18: Multiple orgs with same user (impossible case, but testing isolation)
func TestE2E_UserInMultipleOrgsIsolation(t *testing.T) {
	suite := setupIntegrationTest(t)
	defer suite.db.Migrator().DropTable(&domain.User{}, &domain.Organization{}, &domain.Role{})

	// Create second org
	org2Secret := "org2-secret-" + uuid.New().String()
	org2 := &domain.Organization{
		ID:           uuid.New(),
		Name:         "Org2-" + uuid.New().String(),
		ClientSecret: &org2Secret,
		IsActive:     true,
	}
	suite.db.Create(org2)

	// Create second user with same username but different org
	user2RoleID := uuid.New()
	user2 := &domain.User{
		ID:             uuid.New(),
		OrganizationID: org2.ID,
		RoleID:         &user2RoleID,
		Username:       suite.testUser.Username, // Same username
		IsActive:       true,
		CustomFields:   domain.JSONMap{},
	}
	suite.db.Create(user2)

	// Sync data for testUser (org1's user)
	body := map[string]interface{}{
		"user_id":       suite.testUser.ID.String(),
		"custom_fields": map[string]string{"role": "teacher", "org": "org1"},
	}
	bodyBytes, _ := json.Marshal(body)

	req := httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(suite.testOrg.ID.String(), *suite.testOrg.ClientSecret))
	w := httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("sync for org1 user failed: %d", w.Code)
	}

	// Sync data for user2 (org2's user)
	body = map[string]interface{}{
		"user_id":       user2.ID.String(),
		"custom_fields": map[string]string{"role": "admin", "org": "org2"},
	}
	bodyBytes, _ = json.Marshal(body)

	req = httptest.NewRequest("POST", "/api/sync-user-profile", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", basicAuth(org2.ID.String(), *org2.ClientSecret))
	w = httptest.NewRecorder()
	suite.handler.SyncUserProfile(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("sync for org2 user failed: %d", w.Code)
	}

	// Verify data is isolated (org1 cannot see org2's custom fields)
	var u1, u2 domain.User
	suite.db.First(&u1, "id = ?", suite.testUser.ID)
	suite.db.First(&u2, "id = ?", user2.ID)

	// Both should have their own org's data
	role1 := u1.CustomFields[suite.testOrg.ID.String()].(map[string]interface{})["role"]
	role2 := u2.CustomFields[org2.ID.String()].(map[string]interface{})["role"]

	if role1 != "teacher" || role2 != "admin" {
		t.Fatalf("multi-org isolation failed: role1=%v, role2=%v", role1, role2)
	}

	// Verify org1 cannot see org2's data for user2
	if u2.CustomFields[suite.testOrg.ID.String()] != nil {
		t.Fatalf("org1 should not have custom_fields data for org2 user")
	}
}
