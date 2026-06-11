package handler

import (
	"fmt"
	"net/http"
	"time"

	"github.com/omerrana374/gatemint/internal/domain"
)

type AdminDashboardHandler struct {
	orgRepo domain.OrganizationRepository
}

func NewAdminDashboardHandler(orgRepo domain.OrganizationRepository) *AdminDashboardHandler {
	return &AdminDashboardHandler{orgRepo: orgRepo}
}

type orgResponse struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DisplayName  string `json:"display_name"`
	ClientSecret string `json:"client_secret"`
	HasSecret    bool   `json:"has_secret"`
	CreatedAt    string `json:"created_at"`
}

// GET /api/admin/registered-clients - Returns all registered organizations
func (h *AdminDashboardHandler) GetRegisteredClients(w http.ResponseWriter, r *http.Request) {
	orgs, err := h.orgRepo.FindAll(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to fetch clients: %v", err))
		return
	}

	if orgs == nil {
		orgs = []domain.Organization{}
	}

	result := make([]orgResponse, len(orgs))
	for i, org := range orgs {
		secret := ""
		hasSecret := false
		if org.ClientSecret != nil && *org.ClientSecret != "" {
			secret = *org.ClientSecret
			hasSecret = true
		}
		result[i] = orgResponse{
			ID:           org.ID.String(),
			Name:         org.Name,
			DisplayName:  org.DisplayName,
			ClientSecret: secret,
			HasSecret:    hasSecret,
			CreatedAt:    org.CreatedAt.Format(time.RFC3339),
		}
	}

	writeJSON(w, http.StatusOK, result)
}
