package phone

import (
	"fmt"
	"regexp"
	"strings"
)

var nonDigit = regexp.MustCompile(`\D`)

// PakistaniNormalizer normalizes phone numbers to the Pakistani 03XXXXXXXXX format (11 digits).
//
// Handles:
//   +923224084003  → 03224084003
//   923224084003   → 03224084003
//   3224084003     → 03224084003
//   03224084003    → 03224084003
//   92 322 408 400 → 03224084003
func PakistaniNormalizer(raw string) (string, error) {
	digits := nonDigit.ReplaceAllString(strings.TrimSpace(raw), "")

	switch {
	case strings.HasPrefix(digits, "92"):
		digits = "0" + digits[2:]
	case len(digits) == 10 && !strings.HasPrefix(digits, "0"):
		digits = "0" + digits
	}

	if len(digits) != 11 || !strings.HasPrefix(digits, "03") {
		return "", fmt.Errorf("invalid Pakistani mobile number: %q", raw)
	}

	return digits, nil
}

// StrategyForCode returns the phone normalization Strategy for the given code.
// Supported codes: "pk" (Pakistani), "" or "none" (no normalization).
func StrategyForCode(code string) Strategy {
	switch strings.ToLower(code) {
	case "pk":
		return PakistaniNormalizer
	default:
		return None
	}
}
