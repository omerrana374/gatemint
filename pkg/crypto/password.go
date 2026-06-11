package crypto

import "golang.org/x/crypto/bcrypt"

const DefaultBcryptCost = 12

// HashPassword returns a bcrypt hash using the given cost factor.
// Use DefaultBcryptCost normally; pass 10 for Client 1 compatibility.
func HashPassword(password string, cost int) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// CheckPassword returns true if the plain-text password matches the stored hash.
// Works regardless of cost factor — bcrypt embeds the cost in the hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// IsHashed returns true if the string looks like a bcrypt hash already.
// Used when an admin creates a user and may pass a pre-hashed password.
func IsHashed(s string) bool {
	return len(s) > 4 && s[:4] == "$2b$" || len(s) > 4 && s[:4] == "$2a$"
}
