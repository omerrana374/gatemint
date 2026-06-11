package handler

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/orenda/auth-service/internal/domain"
)

type HostedAuthHandler struct {
	authSvc  domain.AuthService
	orgSvc   domain.OrgService
	orgRepo  domain.OrganizationRepository
	roleRepo domain.RoleRepository
	tokenSvc domain.TokenService
}

func NewHostedAuthHandler(
	authSvc domain.AuthService,
	orgSvc domain.OrgService,
	orgRepo domain.OrganizationRepository,
	roleRepo domain.RoleRepository,
	tokenSvc domain.TokenService,
) *HostedAuthHandler {
	return &HostedAuthHandler{
		authSvc:  authSvc,
		orgSvc:   orgSvc,
		orgRepo:  orgRepo,
		roleRepo: roleRepo,
		tokenSvc: tokenSvc,
	}
}

type loginPageData struct {
	OrgID    string
	OrgName  string
	OrgLogo  string
	Error    string
}

type signupPageData struct {
	OrgID    string
	OrgName  string
	OrgLogo  string
	Error    string
}

// GET /auth/login?org_id=<uuid>
func (h *HostedAuthHandler) ShowLogin(w http.ResponseWriter, r *http.Request) {
	orgIDStr := r.URL.Query().Get("org_id")
	if orgIDStr == "" {
		writeError(w, http.StatusBadRequest, "org_id is required")
		return
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid org_id")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusNotFound, "organization not found")
		return
	}

	if org.CallbackURL == "" {
		writeError(w, http.StatusBadRequest, "callback_url not configured for this organization")
		return
	}

	data := loginPageData{
		OrgID:   orgID.String(),
		OrgName: org.DisplayName,
		OrgLogo: org.LogoURL,
	}

	renderTemplate(w, "login.html", data)
}

// GET /auth/signup?org_id=<uuid>
func (h *HostedAuthHandler) ShowSignup(w http.ResponseWriter, r *http.Request) {
	orgIDStr := r.URL.Query().Get("org_id")
	if orgIDStr == "" {
		writeError(w, http.StatusBadRequest, "org_id is required")
		return
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid org_id")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusNotFound, "organization not found")
		return
	}

	if org.CallbackURL == "" {
		writeError(w, http.StatusBadRequest, "callback_url not configured for this organization")
		return
	}

	data := signupPageData{
		OrgID:   orgID.String(),
		OrgName: org.DisplayName,
		OrgLogo: org.LogoURL,
	}

	renderTemplate(w, "signup.html", data)
}

// POST /auth/login — process login form
func (h *HostedAuthHandler) ProcessLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.redirectWithError(w, r, "invalid_form", "invalid form data")
		return
	}

	orgIDStr := r.FormValue("org_id")
	identifier := strings.TrimSpace(r.FormValue("identifier"))
	password := r.FormValue("password")

	if orgIDStr == "" || identifier == "" || password == "" {
		h.redirectWithError(w, r, "invalid_form", "all fields are required")
		return
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		h.redirectWithError(w, r, "invalid_org", "invalid organization")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil {
		h.redirectWithError(w, r, "org_not_found", "organization not found")
		return
	}

	if org.CallbackURL == "" {
		h.redirectWithError(w, r, "no_callback", "callback_url not configured")
		return
	}

	// Attempt login
	loginReq := &domain.LoginRequest{
		OrgID:     orgID,
		IP:        realIP(r),
		UserAgent: r.UserAgent(),
		Password:  password,
	}

	// Try identifier as email → phone → username (email is most specific)
	if isEmail(identifier) {
		loginReq.Email = identifier
	} else if isPhoneNumber(identifier) {
		loginReq.MobileNumber = identifier
	} else {
		loginReq.Username = identifier
	}

	loginResp, err := h.authSvc.Login(r.Context(), loginReq)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrAccountLocked):
			h.redirectWithError(w, r, "account_locked", "Account temporarily locked. Try again in 15 minutes.")
		case errors.Is(err, domain.ErrInvalidCredentials), errors.Is(err, domain.ErrNoLoginIdentifier):
			h.redirectWithError(w, r, "invalid_credentials", "Invalid credentials")
		case errors.Is(err, domain.ErrUserInactive):
			h.redirectWithError(w, r, "user_inactive", "Account is deactivated")
		default:
			h.redirectWithError(w, r, "internal_error", "Internal server error")
		}
		return
	}

	h.redirectWithTokens(w, r, org.CallbackURL, loginResp.AccessToken, loginResp.RefreshToken, loginResp.ExpiresIn)
}

// POST /auth/signup — process signup form
func (h *HostedAuthHandler) ProcessSignup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.redirectWithError(w, r, "invalid_form", "invalid form data")
		return
	}

	orgIDStr := r.FormValue("org_id")
	username := strings.TrimSpace(r.FormValue("username"))
	phone := strings.TrimSpace(r.FormValue("phone"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	if orgIDStr == "" {
		writeError(w, http.StatusBadRequest, "org_id is required")
		return
	}
	if username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		h.redirectWithError(w, r, "invalid_org", "invalid organization")
		return
	}

	org, err := h.orgRepo.FindByID(r.Context(), orgID)
	if err != nil {
		h.redirectWithError(w, r, "org_not_found", "organization not found")
		return
	}

	if org.CallbackURL == "" {
		h.redirectWithError(w, r, "no_callback", "callback_url not configured")
		return
	}

	// Create user via org service (role is optional — client assigns roles via enrichment hook)
	createReq := &domain.CreateUserRequest{
		OrgID:        orgID,
		Username:     username,
		MobileNumber: phone,
		Email:        email,
		Password:     password,
		RoleID:       nil, // Client owns role assignment, not Taleemabad
		IsActive:     true,
		IsStaff:      false,
		ConsentGiven: true,
		IP:           realIP(r),
		UserAgent:    r.UserAgent(),
	}

	defer func() {
		if r := recover(); r != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("Signup panic: %v", r))
		}
	}()

	userResp, err := h.orgSvc.CreateUser(r.Context(), createReq)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("CreateUser error: %v", err))
		return
	}

	if userResp == nil {
		writeError(w, http.StatusInternalServerError, "CreateUser returned nil response")
		return
	}

	// Verify username was saved
	if userResp.Name == "" {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("Username not saved. User ID: %s", userResp.ID))
		return
	}

	// Now log the user in (get tokens)
	loginReq := &domain.LoginRequest{
		Username: username,
		Password: password,
		IP:       realIP(r),
		UserAgent: r.UserAgent(),
	}

	loginResp, err := h.authSvc.Login(r.Context(), loginReq)
	if err != nil {
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("Login failed: %v", err))
		return
	}

	if loginResp == nil {
		writeError(w, http.StatusInternalServerError, "Login returned nil response")
		return
	}

	h.redirectWithTokens(w, r, org.CallbackURL, loginResp.AccessToken, loginResp.RefreshToken, loginResp.ExpiresIn)
}

// redirectWithTokens redirects to the callback URL with tokens in URL fragment
func (h *HostedAuthHandler) redirectWithTokens(w http.ResponseWriter, r *http.Request, callbackURL, accessToken, refreshToken string, expiresIn int64) {
	fragment := url.Values{
		"access_token":  {accessToken},
		"refresh_token": {refreshToken},
		"expires_in":    {formatInt64(expiresIn)},
	}.Encode()

	redirectURL := callbackURL + "#" + fragment
	http.Redirect(w, r, redirectURL, http.StatusSeeOther)
}

// redirectWithError redirects to the callback URL with an error in the query param
func (h *HostedAuthHandler) redirectWithError(w http.ResponseWriter, r *http.Request, errorCode, errorMsg string) {
	orgIDStr := r.FormValue("org_id")
	if orgIDStr == "" {
		writeError(w, http.StatusBadRequest, "org_id is required")
		return
	}

	orgID, err := uuid.Parse(orgIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid org_id")
		return
	}

	org, err := h.orgRepo.FindByID(context.Background(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "organization lookup failed")
		return
	}

	if org.CallbackURL == "" {
		writeError(w, http.StatusInternalServerError, "callback_url not configured")
		return
	}

	// Show form again with error message instead of redirecting
	// This gives user a chance to correct the input
	if strings.Contains(r.RequestURI, "/auth/login") {
		data := loginPageData{
			OrgID:   orgID.String(),
			OrgName: org.DisplayName,
			OrgLogo: org.LogoURL,
			Error:   errorMsg,
		}
		renderTemplate(w, "login.html", data)
	} else {
		data := signupPageData{
			OrgID:   orgID.String(),
			OrgName: org.DisplayName,
			OrgLogo: org.LogoURL,
			Error:   errorMsg,
		}
		renderTemplate(w, "signup.html", data)
	}
}

// renderTemplate renders an HTML template from web/hosted/
func renderTemplate(w http.ResponseWriter, name string, data interface{}) {
	tmpl, err := template.ParseFiles("./web/hosted/" + name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "template rendering failed")
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		writeError(w, http.StatusInternalServerError, "template execution failed")
	}
}

// Helper functions

func isPhoneNumber(s string) bool {
	// Phone numbers: mostly digits with formatting chars (+, -, space, parens)
	// Must be at least 9 digits and only contain allowed characters
	if len(s) == 0 {
		return false
	}
	digitCount := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digitCount++
		} else if c != '+' && c != '-' && c != ' ' && c != '(' && c != ')' {
			return false // Contains other chars → not a phone number
		}
	}
	return digitCount >= 9 // At least 9 digits
}

func isEmail(s string) bool {
	return strings.Contains(s, "@")
}

func formatInt64(n int64) string {
	return fmt.Sprintf("%d", n)
}
