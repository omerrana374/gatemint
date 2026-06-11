package handler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/internal/middleware"
	"golang.org/x/crypto/bcrypt"
)

type ClientRegistrationHandler struct {
	orgSvc domain.OrgService
	orgRepo domain.OrganizationRepository
	tokenSvc domain.TokenService
}

func NewClientRegistrationHandler(
	orgSvc domain.OrgService,
	orgRepo domain.OrganizationRepository,
	tokenSvc domain.TokenService,
) *ClientRegistrationHandler {
	return &ClientRegistrationHandler{
		orgSvc:   orgSvc,
		orgRepo:  orgRepo,
		tokenSvc: tokenSvc,
	}
}

type registerPageData struct {
	Error string
}

type registerSuccessPageData struct {
	ClientID     string
	ClientSecret string
}

// GET /register - Show registration form
func (h *ClientRegistrationHandler) ShowRegister(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, "register.html", registerPageData{})
}

// POST /register - Process registration
func (h *ClientRegistrationHandler) ProcessRegister(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderTemplate(w, "register.html", registerPageData{Error: "Invalid form data"})
		return
	}

	orgName := strings.TrimSpace(r.FormValue("org_name"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	callbackURL := strings.TrimSpace(r.FormValue("callback_url"))

	if orgName == "" || email == "" || password == "" {
		renderTemplate(w, "register.html", registerPageData{Error: "All fields are required"})
		return
	}

	// Call existing Signup service
	req := &domain.OrgSignupRequest{
		OrganizationName: orgName,
		AdminEmail:       email,
		ContactNumber:    email, // Use email as phone for now
		Password:         password,
		ConsentGiven:     true,
		IP:               realIP(r),
		UserAgent:        r.UserAgent(),
	}

	signupResp, err := h.orgSvc.Signup(r.Context(), req)
	if err != nil {
		renderTemplate(w, "register.html", registerPageData{Error: fmt.Sprintf("Signup failed: %v", err)})
		return
	}

	// Generate client secret plaintext
	plainSecret := generateClientSecret()

	// Hash the secret for storage
	hashedSecret, err := bcrypt.GenerateFromPassword([]byte(plainSecret), bcrypt.DefaultCost)
	if err != nil {
		renderTemplate(w, "register.html", registerPageData{Error: fmt.Sprintf("Failed to generate credentials: %v", err)})
		return
	}

	// Store hashed secret
	if err := h.orgRepo.UpdateClientSecret(r.Context(), signupResp.Organization.ID, string(hashedSecret)); err != nil {
		renderTemplate(w, "register.html", registerPageData{Error: fmt.Sprintf("Failed to generate credentials: %v", err)})
		return
	}

	// Store callback URL if provided
	if callbackURL != "" {
		if err := h.orgRepo.UpdateCallbackURL(r.Context(), signupResp.Organization.ID, callbackURL); err != nil {
			// Log but don't fail — callback URL can be updated later
			fmt.Printf("Warning: failed to store callback URL: %v\n", err)
		}
	}

	// Set JWT token in HTTP-only cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "auth_token",
		Value:    signupResp.AccessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})

	// Render success page with plaintext secret (shown once, server-side only)
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; object-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	renderTemplate(w, "register_success.html", registerSuccessPageData{
		ClientID:     signupResp.Organization.ID.String(),
		ClientSecret: plainSecret,
	})
}

// GET /dashboard - Show credentials dashboard
func (h *ClientRegistrationHandler) ShowDashboard(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, "dashboard.html", nil)
}

// GET /dashboard/login - Show dashboard login form
func (h *ClientRegistrationHandler) ShowDashboardLogin(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, "dashboard_login.html", nil)
}

// GET /api/dashboard/keys - Return client credentials (auth protected)
func (h *ClientRegistrationHandler) GetKeys(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetClaims(r.Context())
	if !ok || claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), claims.OrgID)
	if err != nil {
		writeError(w, http.StatusNotFound, "organization not found")
		return
	}

	response := map[string]interface{}{
		"client_id":   claims.OrgID.String(),
		"callback_url": org.CallbackURL,
	}

	writeJSON(w, http.StatusOK, response)
}

// POST /api/dashboard/callback-url - Update callback URL (auth protected)
func (h *ClientRegistrationHandler) UpdateCallbackURL(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetClaims(r.Context())
	if !ok || claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req struct {
		CallbackURL string `json:"callback_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.CallbackURL == "" {
		writeError(w, http.StatusBadRequest, "callback_url is required")
		return
	}

	// Validate that it's a valid HTTPS URL
	if !strings.HasPrefix(req.CallbackURL, "https://") {
		writeError(w, http.StatusBadRequest, "callback_url must be HTTPS")
		return
	}

	if err := h.orgRepo.UpdateCallbackURL(r.Context(), claims.OrgID, req.CallbackURL); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update callback URL")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"success": "true"})
}

// Helper to generate client_secret (ts_ prefix + 32 hex chars)
func generateClientSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// Fallback if crypto/rand fails
		return "ts_" + hex.EncodeToString([]byte("fallback-secret-key-32-bytes-xxxxx"))
	}
	return "ts_" + hex.EncodeToString(b)
}

