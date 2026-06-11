package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/omerrana374/gatemint/internal/domain"
)

type OrgHandler struct {
	orgSvc domain.OrgService
}

func NewOrgHandler(orgSvc domain.OrgService) *OrgHandler {
	return &OrgHandler{orgSvc}
}

// POST /api/organizations/signup
func (h *OrgHandler) Signup(w http.ResponseWriter, r *http.Request) {
	var req domain.OrgSignupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.OrganizationName == "" || req.ContactNumber == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "organizationName, contactNumber, and password are required")
		return
	}
	if len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
		return
	}

	req.IP = realIP(r)
	req.UserAgent = r.UserAgent()

	resp, err := h.orgSvc.Signup(r.Context(), &req)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrOrgAlreadyExists):
			writeError(w, http.StatusConflict, "organization name already exists")
		default:
			// Log detailed error for debugging (remove once issue is resolved)
			eMsg := err.Error()
			if len(eMsg) > 200 {
				eMsg = eMsg[:200]
			}
			writeError(w, http.StatusInternalServerError, "signup failed: "+eMsg)
		}
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}
