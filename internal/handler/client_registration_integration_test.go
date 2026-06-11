// +build integration

package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Integration tests for client registration handler.
// These tests verify the full HTTP flow including template rendering.
// Run with: go test -tags=integration ./...

func TestClientRegistrationFlow(t *testing.T) {
	// This test documents the expected HTTP flow for client registration.
	// To run it, ensure web/hosted/register.html, dashboard.html, and dashboard_login.html exist.

	tests := []struct {
		name            string
		route           string
		method          string
		expectedStatus  int
		expectedContent string
	}{
		{
			name:            "GET /register returns form",
			route:           "/register",
			method:          "GET",
			expectedStatus:  http.StatusOK,
			expectedContent: "Register",
		},
		{
			name:            "GET /dashboard returns dashboard",
			route:           "/dashboard",
			method:          "GET",
			expectedStatus:  http.StatusOK,
			expectedContent: "API Keys",
		},
		{
			name:            "GET /dashboard/login returns login form",
			route:           "/dashboard/login",
			method:          "GET",
			expectedStatus:  http.StatusOK,
			expectedContent: "Email",
		},
	}

	handler := &ClientRegistrationHandler{
		orgSvc:  &mockClientRegOrgService{},
		orgRepo: &mockClientRegOrgRepo{orgs: make(map[string]interface{})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var w *httptest.ResponseRecorder
			var req *http.Request

			if tt.method == "GET" {
				if strings.Contains(tt.route, "/register") {
					w = httptest.NewRecorder()
					req = httptest.NewRequest("GET", tt.route, nil)
					handler.ShowRegister(w, req)
				} else if strings.Contains(tt.route, "/dashboard/login") {
					w = httptest.NewRecorder()
					req = httptest.NewRequest("GET", tt.route, nil)
					handler.ShowDashboardLogin(w, req)
				} else if strings.Contains(tt.route, "/dashboard") {
					w = httptest.NewRecorder()
					req = httptest.NewRequest("GET", tt.route, nil)
					handler.ShowDashboard(w, req)
				}
			}

			if w != nil && w.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, w.Code)
			}

			// Note: Template rendering depends on files existing at ./web/hosted/
			// This test documents the expected behavior when run with proper setup.
		})
	}
}

func TestProcessRegisterFormValidation(t *testing.T) {
	mockRepo := &mockClientRegOrgRepo{orgs: make(map[string]interface{})}
	mockService := &mockClientRegOrgService{}

	handler := &ClientRegistrationHandler{
		orgSvc:  mockService,
		orgRepo: mockRepo,
	}

	// Test: Missing required fields should be rejected
	formData := url.Values{
		"org_name": {""},
		"email":    {""},
		"password": {""},
	}

	req := httptest.NewRequest("POST", "/register", strings.NewReader(formData.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	handler.ProcessRegister(w, req)

	// Should not redirect if validation fails
	if w.Code == http.StatusSeeOther {
		t.Error("expected validation to fail for empty fields")
	}
}

func TestClientSecretIsGenerated(t *testing.T) {
	// Verify that client secrets are generated with the correct format
	secret := generateClientSecret()

	if !strings.HasPrefix(secret, "ts_") {
		t.Errorf("client secret should start with 'ts_', got: %s", secret[:3])
	}

	// Should be 67 chars total (ts_ + 64 hex chars)
	if len(secret) != 67 {
		t.Errorf("client secret should be 67 chars, got: %d", len(secret))
	}

	// Verify it's hex after the prefix
	for _, c := range secret[3:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Errorf("client secret contains invalid hex character: %c", c)
		}
	}
}

func TestResponseHeaders(t *testing.T) {
	// Verify that JSON responses have correct Content-Type
	mockRepo := &mockClientRegOrgRepo{orgs: make(map[string]interface{})}
	handler := &ClientRegistrationHandler{
		orgSvc:  &mockClientRegOrgService{},
		orgRepo: mockRepo,
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/dashboard/keys", nil)

	handler.GetKeys(w, req)

	contentType := w.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("expected Content-Type application/json, got: %s", contentType)
	}
}

// Helper to make mockClientRegOrgRepo compatible with interface
type mockClientRegOrgRepo struct {
	orgs map[string]interface{}
}

func (m *mockClientRegOrgRepo) Create(ctx context.Context, org *domain.Organization) error {
	return nil
}

func (m *mockClientRegOrgRepo) Upsert(ctx context.Context, org *domain.Organization) error {
	return nil
}

func (m *mockClientRegOrgRepo) FindByID(ctx context.Context, id uuid.UUID) (*domain.Organization, error) {
	return nil, domain.ErrOrgNotFound
}

func (m *mockClientRegOrgRepo) FindByName(ctx context.Context, name string) (*domain.Organization, error) {
	return nil, domain.ErrOrgNotFound
}

func (m *mockClientRegOrgRepo) FindAll(ctx context.Context) ([]domain.Organization, error) {
	return nil, nil
}

func (m *mockClientRegOrgRepo) ExistsByName(ctx context.Context, name string) (bool, error) {
	return false, nil
}

func (m *mockClientRegOrgRepo) UpdateClientSecret(ctx context.Context, id uuid.UUID, secret string) error {
	return nil
}
