package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// RequireServiceKey returns middleware that validates a static API key
// from the Authorization: Bearer <key> header using constant-time comparison.
func RequireServiceKey(key string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractBearer(r)
			if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(key)) != 1 {
				http.Error(w, `{"error":"invalid or missing service key"}`, http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ServiceKeyOrPlatformAdmin accepts either a valid service API key
// or a valid platform admin JWT. This allows both the client's server
// (using the service key) and the admin console (using JWT) to call
// the provisioning endpoints.
func ServiceKeyOrPlatformAdmin(serviceKey string, jwtAuth, adminCheck func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractBearer(r)
			if token == "" {
				http.Error(w, `{"error":"authorization required"}`, http.StatusUnauthorized)
				return
			}

			// Try service key first (constant-time compare)
			if subtle.ConstantTimeCompare([]byte(token), []byte(serviceKey)) == 1 {
				next.ServeHTTP(w, r)
				return
			}

			// Fall through to platform admin JWT chain
			jwtAuth(adminCheck(next)).ServeHTTP(w, r)
		})
	}
}

func extractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
}
