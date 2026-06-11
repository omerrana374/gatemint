package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/omerrana374/gatemint/internal/domain"
)

type AdminHandler struct {
	adminSvc domain.AdminService
}

func NewAdminHandler(adminSvc domain.AdminService) *AdminHandler {
	return &AdminHandler{adminSvc}
}

// POST /api/admin/login
func (h *AdminHandler) Login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	resp, err := h.adminSvc.Login(r.Context(), body.Email, body.Password)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// GET /api/admin/organizations
func (h *AdminHandler) ListOrganizations(w http.ResponseWriter, r *http.Request) {
	orgs, err := h.adminSvc.ListOrganizations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, orgs)
}

// POST /api/admin/organizations/{id}/import
func (h *AdminHandler) ImportOrg(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	orgID, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid organization id")
		return
	}

	var req domain.ImportOrgRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if len(req.Roles) == 0 && len(req.Users) == 0 {
		writeError(w, http.StatusBadRequest, "roles or users array is required")
		return
	}

	resp, err := h.adminSvc.ImportOrg(r.Context(), orgID, &req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// POST /api/admin/organizations — create or sync an organization (idempotent)
func (h *AdminHandler) CreateOrganization(w http.ResponseWriter, r *http.Request) {
	var req domain.CreateOrgRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.ID == (uuid.UUID{}) || req.Name == "" {
		writeError(w, http.StatusBadRequest, "id and name are required")
		return
	}

	resp, created, err := h.adminSvc.CreateOrganization(r.Context(), &req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if created {
		writeJSON(w, http.StatusCreated, resp)
	} else {
		writeJSON(w, http.StatusOK, resp)
	}
}

// POST /api/admin/roles — create or sync a role for an organization (idempotent)
func (h *AdminHandler) CreateRole(w http.ResponseWriter, r *http.Request) {
	var req domain.CreateRoleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.ID == (uuid.UUID{}) || req.Name == "" || req.OrganizationID == (uuid.UUID{}) {
		writeError(w, http.StatusBadRequest, "id, name, and organizationId are required")
		return
	}

	resp, created, err := h.adminSvc.CreateRole(r.Context(), &req)
	if err != nil {
		if errors.Is(err, domain.ErrOrgNotFound) {
			writeError(w, http.StatusBadRequest, "organization not found — create it first via POST /api/admin/organizations")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if created {
		writeJSON(w, http.StatusCreated, resp)
	} else {
		writeJSON(w, http.StatusOK, resp)
	}
}

// POST /api/admin/users — provision a user in any organization (service key or platform admin)
func (h *AdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req domain.AdminCreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.OrganizationID == (uuid.UUID{}) || req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "organizationId, username, and password are required")
		return
	}

	resp, err := h.adminSvc.CreateUser(r.Context(), &req)
	if err != nil {
		if errors.Is(err, domain.ErrOrgNotFound) {
			writeError(w, http.StatusBadRequest, "organization not found")
			return
		}
		if errors.Is(err, domain.ErrUserAlreadyExists) {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
		if errors.Is(err, domain.ErrNoLoginIdentifier) {
			writeError(w, http.StatusBadRequest, "mobileNumber or email is required")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// GET /api/admin/organizations/{id}/users
func (h *AdminHandler) ListOrgUsers(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	orgID, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid organization id")
		return
	}

	users, err := h.adminSvc.ListOrgUsers(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, users)
}
