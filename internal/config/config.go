package config

import (
	"os"
	"strconv"
)

type Config struct {
	Server        ServerConfig
	Database      DatabaseConfig
	JWT           JWTConfig
	Auth          AuthConfig
	Email         EmailConfig
	ServiceAPIKey string
}

type ServerConfig struct {
	Port string
}

type DatabaseConfig struct {
	DSN string
}

type JWTConfig struct {
	PrivateKeyPath  string
	PublicKeyPath   string
	AccessTokenTTL  int // seconds
	RefreshTokenTTL int // seconds
}

// AuthConfig controls authentication behaviour — configurable per deployment.
type AuthConfig struct {
	// PhoneNormalization: "pk" for Pakistani 03XXXXXXXXX, "none" or "" for no normalization.
	PhoneNormalization string
	// BcryptCost: password hashing cost. Default 12. Set to 10 for Client 1 compatibility.
	BcryptCost int
	// BaseURI: base URL used in password reset email links.
	BaseURI string
	// PIIEncryptionKey: secret used to derive the AES-256-GCM key for phone/email encryption.
	PIIEncryptionKey string
}

type EmailConfig struct {
	FromAddress string
	AWSRegion   string
}

func Load() *Config {
	return &Config{
		Server: ServerConfig{
			Port: getEnv("SERVER_PORT", "8080"),
		},
		Database: DatabaseConfig{
			DSN: getEnv("DATABASE_DSN", "host=localhost user=postgres password=postgres dbname=auth_service port=5432 sslmode=disable"),
		},
		JWT: JWTConfig{
			PrivateKeyPath:  getEnv("JWT_PRIVATE_KEY_PATH", "./keys/private.pem"),
			PublicKeyPath:   getEnv("JWT_PUBLIC_KEY_PATH", "./keys/public.pem"),
			AccessTokenTTL:  getEnvInt("JWT_ACCESS_TTL", 3600),
			RefreshTokenTTL: getEnvInt("JWT_REFRESH_TTL", 604800),
		},
		Auth: AuthConfig{
			PhoneNormalization: getEnv("PHONE_NORMALIZATION", "pk"),
			BcryptCost:         getEnvInt("BCRYPT_COST", 10),
			BaseURI:            getEnv("BASE_URI", "http://localhost:3000"),
			PIIEncryptionKey:   getEnv("PII_ENCRYPTION_KEY", ""),
		},
		Email: EmailConfig{
			FromAddress: getEnv("SES_FROM_EMAIL", ""),
			AWSRegion:   getEnv("AWS_REGION", "us-east-1"),
		},
		ServiceAPIKey: getEnv("SERVICE_API_KEY", ""),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return fallback
}
