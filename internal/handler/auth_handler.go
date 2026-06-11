package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/omerrana374/gatemint/internal/domain"
	"github.com/omerrana374/gatemint/internal/middleware"
)

type AuthHandler struct {
	authSvc  domain.AuthService
	tokenSvc domain.TokenService
}

func NewAuthHandler(authSvc domain.AuthService, tokenSvc domain.TokenService) *AuthHandler {
	return &AuthHandler{authSvc: authSvc, tokenSvc: tokenSvc}
}

// POST /api/login
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req domain.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.MobileNumber == "" && req.Email == "" && req.Username == "" {
		writeError(w, http.StatusBadRequest, "mobileNumber, email, or username is required")
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}

	req.IP = realIP(r)
	req.UserAgent = r.UserAgent()

	resp, err := h.authSvc.Login(r.Context(), &req)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrAccountLocked):
			writeError(w, http.StatusTooManyRequests, "Account temporarily locked due to too many failed login attempts. Please try again in 15 minutes.")
		case errors.Is(err, domain.ErrInvalidCredentials), errors.Is(err, domain.ErrNoLoginIdentifier):
			writeError(w, http.StatusUnauthorized, "Invalid mobile number or password")
		case errors.Is(err, domain.ErrUserInactive):
			writeError(w, http.StatusUnauthorized, "Account is deactivated")
		default:
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// POST /api/refresh
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "refreshToken is required")
		return
	}

	resp, err := h.authSvc.Refresh(r.Context(), body.RefreshToken, realIP(r), r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidToken):
			writeError(w, http.StatusUnauthorized, "Invalid or expired refresh token")
		case errors.Is(err, domain.ErrUserInactive):
			writeError(w, http.StatusUnauthorized, "Account is deactivated")
		default:
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// POST /api/logout
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "refreshToken is required")
		return
	}

	if err := h.authSvc.Logout(r.Context(), body.RefreshToken); err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidToken):
			writeError(w, http.StatusUnauthorized, "Invalid or already revoked refresh token")
		default:
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}
	writeMessage(w, http.StatusOK, "Logged out successfully")
}

// GET /api/user
func (h *AuthHandler) GetUser(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetClaims(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	user, err := h.authSvc.GetUser(r.Context(), claims.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

// POST /api/forgot-password
func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req domain.ForgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.MobileNumber == "" && req.Email == "" {
		writeMessage(w, http.StatusBadRequest, "Mobile number or email is required")
		return
	}

	// Always return generic success — never reveal whether user exists
	_ = h.authSvc.ForgotPassword(r.Context(), &req)
	writeMessage(w, http.StatusOK,
		"If an account exists with this email or mobile number, a password reset email will be sent. Please check your email inbox and spam folder.")
}

// POST /api/reset-password
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req domain.ResetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Token == "" || req.NewPassword == "" {
		writeMessage(w, http.StatusBadRequest, "Token and new password are required")
		return
	}
	if len(req.NewPassword) < 6 {
		writeMessage(w, http.StatusBadRequest, "Password must be at least 6 characters long")
		return
	}

	if err := h.authSvc.ResetPassword(r.Context(), &req); err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidResetToken):
			writeMessage(w, http.StatusBadRequest, "Invalid or expired reset token")
		default:
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeMessage(w, http.StatusOK, "Password reset successful. You can now login with your new password.")
}

// extractBearerToken pulls the raw token from "Authorization: Bearer <token>"
func extractBearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
}

// realIP extracts the client IP, respecting common proxy headers.
func realIP(r *http.Request) string {
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		// X-Forwarded-For can be a comma-separated list; take the first
		return strings.SplitN(ip, ",", 2)[0]
	}
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	return r.RemoteAddr
}
