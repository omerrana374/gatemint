package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"github.com/omerrana374/gatemint/internal/config"
	"github.com/omerrana374/gatemint/internal/handler"
	"github.com/omerrana374/gatemint/internal/middleware"
	"github.com/omerrana374/gatemint/internal/repository"
	"github.com/omerrana374/gatemint/internal/service"
	"github.com/omerrana374/gatemint/pkg/crypto"
	"github.com/omerrana374/gatemint/pkg/email"
	"github.com/omerrana374/gatemint/pkg/phone"
	"github.com/omerrana374/gatemint/pkg/token"
)

func main() {
	// Load .env if present (ignored in production where env vars are set externally)
	if err := godotenv.Load(); err != nil {
		log.Println("no .env file found — using environment variables")
	}

	cfg := config.Load()

	// Database
	db, err := repository.NewDB(cfg.Database.DSN)
	if err != nil {
		log.Fatalf("database: %v", err)
	}

	// PII encryptor — AES-256-GCM for phone/email at rest
	piiEncryptor, err := crypto.NewPIIEncryptor(cfg.Auth.PIIEncryptionKey)
	if err != nil {
		log.Fatalf("PII encryptor: %v (set PII_ENCRYPTION_KEY in .env)", err)
	}

	// JWT token service (RS256)
	tokenSvc, err := token.NewJWTService(
		cfg.JWT.PrivateKeyPath,
		cfg.JWT.PublicKeyPath,
		cfg.JWT.AccessTokenTTL,
		cfg.JWT.RefreshTokenTTL,
	)
	if err != nil {
		log.Fatalf("token service: %v", err)
	}

	// Email sender (AWS SES — gracefully degrades to noop)
	var emailSender email.Sender
	emailSender, err = email.NewSESSender()
	if err != nil {
		log.Printf("WARNING: SES unavailable (%v) — password reset emails will be logged only", err)
		emailSender = &email.NoOpSender{}
	}

	// Phone normalization strategy
	phoneStrat := phone.StrategyForCode(cfg.Auth.PhoneNormalization)

	// Repositories
	orgRepo := repository.NewOrganizationRepository(db)
	roleRepo := repository.NewRoleRepository(db)
	userRepo := repository.NewUserRepository(db, piiEncryptor)
	rtRepo := repository.NewRefreshTokenRepository(db)
	adminRepo := repository.NewPlatformAdminRepository(db)
	auditRepo := repository.NewAuditRepository(db)
	attemptRepo := repository.NewLoginAttemptRepository(db)

	// Audit logger (fire-and-forget goroutine — never blocks callers)
	auditLogger := repository.NewAuditLogger(auditRepo)

	// Seed platform superadmin on startup (safe — skips if already exists)
	repository.SeedPlatformAdmin(
		adminRepo,
		os.Getenv("PLATFORM_ADMIN_EMAIL"),
		os.Getenv("PLATFORM_ADMIN_NAME"),
		os.Getenv("PLATFORM_ADMIN_PASSWORD"),
		cfg.Auth.BcryptCost,
	)

	// Services
	authSvc := service.NewAuthService(
		userRepo, rtRepo, tokenSvc, emailSender,
		phoneStrat, cfg.Auth.BcryptCost, cfg.Auth.BaseURI,
		auditLogger, attemptRepo,
	)
	orgSvc := service.NewOrgService(
		orgRepo, roleRepo, userRepo, rtRepo,
		tokenSvc, phoneStrat, cfg.Auth.BcryptCost, auditLogger,
	)
	adminSvc := service.NewAdminService(adminRepo, orgRepo, userRepo, roleRepo, tokenSvc, phoneStrat, cfg.Auth.BcryptCost)

	// Handlers
	authHandler := handler.NewAuthHandler(authSvc, tokenSvc)
	orgHandler := handler.NewOrgHandler(orgSvc)
	userHandler := handler.NewUserHandler(orgSvc)
	adminHandler := handler.NewAdminHandler(adminSvc)
	v2Handler := handler.NewV2Handler(authSvc, tokenSvc, orgRepo, userRepo)
	hostedAuthHandler := handler.NewHostedAuthHandler(authSvc, orgSvc, orgRepo, roleRepo, tokenSvc)
	regHandler := handler.NewClientRegistrationHandler(orgSvc, orgRepo, tokenSvc)
	adminDash := handler.NewAdminDashboardHandler(orgRepo)

	// Middleware chains
	auth := middleware.RequireAuth(tokenSvc)
	platformAdmin := func(h http.Handler) http.Handler {
		return auth(middleware.RequirePlatformAdmin(h))
	}

	// Service key or platform admin — for provisioning endpoints
	var serviceOrAdmin func(http.Handler) http.Handler
	if cfg.ServiceAPIKey != "" {
		serviceOrAdmin = middleware.ServiceKeyOrPlatformAdmin(
			cfg.ServiceAPIKey,
			auth,
			middleware.RequirePlatformAdmin,
		)
		log.Println("service API key configured — provisioning endpoints accept service key or platform admin JWT")
	} else {
		serviceOrAdmin = platformAdmin
		log.Println("WARNING: SERVICE_API_KEY not set — provisioning endpoints require platform admin JWT only")
	}

	mux := http.NewServeMux()

	// ── Health check ───────────────────────────────────────────────────
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	// ── Public auth endpoints (rate limited) ───────────────────────────
	mux.Handle("POST /api/organizations/signup",
		middleware.RateLimitAuth(http.HandlerFunc(orgHandler.Signup)))
	mux.Handle("POST /api/login",
		middleware.RateLimitAuth(http.HandlerFunc(authHandler.Login)))
	mux.Handle("POST /api/forgot-password",
		middleware.RateLimitAuth(http.HandlerFunc(authHandler.ForgotPassword)))
	mux.HandleFunc("POST /api/reset-password", authHandler.ResetPassword)

	// ── Token refresh (public — uses refresh token for auth) ───────────
	mux.HandleFunc("POST /api/refresh", authHandler.Refresh)

	// ── Protected auth endpoints ───────────────────────────────────────
	mux.Handle("POST /api/logout", auth(http.HandlerFunc(authHandler.Logout)))
	mux.Handle("GET /api/user", auth(http.HandlerFunc(authHandler.GetUser)))

	// ── User management (org admin — requires level >= 50) ─────────────
	mux.Handle("GET /api/users",
		auth(middleware.RequireMinLevel(50)(http.HandlerFunc(userHandler.GetUsers))))
	mux.Handle("POST /api/users",
		auth(middleware.RequireMinLevel(50)(http.HandlerFunc(userHandler.CreateUser))))
	mux.Handle("PUT /api/users/{id}",
		auth(middleware.RequireMinLevel(50)(http.HandlerFunc(userHandler.UpdateUser))))
	mux.Handle("DELETE /api/users/{id}",
		auth(middleware.RequireMinLevel(50)(http.HandlerFunc(userHandler.DeleteUser))))

	// ── V2 Middleware API (backend-to-backend, HTTP Basic Auth) ───────
	mux.HandleFunc("POST /api/verify-token", v2Handler.VerifyToken)
	mux.HandleFunc("POST /api/sync-user-profile", v2Handler.SyncUserProfile)

	// ── Platform admin API (JWT + IsPlatformAdmin) ─────────────────────
	mux.HandleFunc("POST /api/admin/login", adminHandler.Login)
	mux.Handle("GET /api/admin/organizations", platformAdmin(http.HandlerFunc(adminHandler.ListOrganizations)))
	mux.Handle("POST /api/admin/organizations", serviceOrAdmin(http.HandlerFunc(adminHandler.CreateOrganization)))
	mux.Handle("POST /api/admin/roles", serviceOrAdmin(http.HandlerFunc(adminHandler.CreateRole)))
	mux.Handle("POST /api/admin/users", serviceOrAdmin(http.HandlerFunc(adminHandler.CreateUser)))
	mux.Handle("GET /api/admin/organizations/{id}/users", platformAdmin(http.HandlerFunc(adminHandler.ListOrgUsers)))
	mux.Handle("POST /api/admin/organizations/{id}/import", serviceOrAdmin(http.HandlerFunc(adminHandler.ImportOrg)))

	// ── Hosted login/signup pages (public — for "Login/Sign up with Gatemint") ──
	mux.HandleFunc("GET /auth/login", hostedAuthHandler.ShowLogin)
	mux.HandleFunc("GET /auth/signup", hostedAuthHandler.ShowSignup)
	mux.HandleFunc("POST /auth/login", hostedAuthHandler.ProcessLogin)
	mux.HandleFunc("POST /auth/signup", hostedAuthHandler.ProcessSignup)

	// ── Client registration + credentials dashboard ──────────────────────
	mux.HandleFunc("GET /register", regHandler.ShowRegister)
	mux.HandleFunc("POST /register", regHandler.ProcessRegister)
	mux.HandleFunc("GET /dashboard", regHandler.ShowDashboard)
	mux.HandleFunc("GET /dashboard/login", regHandler.ShowDashboardLogin)
	mux.Handle("GET /api/dashboard/keys", auth(http.HandlerFunc(regHandler.GetKeys)))
	mux.Handle("POST /api/dashboard/callback-url", auth(http.HandlerFunc(regHandler.UpdateCallbackURL)))

	// ── Admin dashboard API (platform admin only) ──────────────────────
	mux.Handle("GET /api/admin/registered-clients", platformAdmin(http.HandlerFunc(adminDash.GetRegisteredClients)))

	// ── Admin console (static files) ───────────────────────────────────
	adminFS := http.FileServer(http.Dir("./web/admin"))
	mux.Handle("/admin/", http.StripPrefix("/admin", adminFS))
	// Redirect bare /admin to the login page
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/index.html", http.StatusFound)
	})

	addr := fmt.Sprintf(":%s", cfg.Server.Port)
	log.Printf("auth-service listening on %s", addr)
	log.Printf("admin console → http://localhost%s/admin", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server: %v", err)
	}
}
