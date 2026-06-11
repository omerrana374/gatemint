package domain

import "errors"

var (
	ErrOrgNotFound        = errors.New("organization not found")
	ErrOrgAlreadyExists   = errors.New("organization already exists")
	ErrUserNotFound       = errors.New("user not found")
	ErrUserAlreadyExists  = errors.New("user already exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUserInactive       = errors.New("account is deactivated")
	ErrNoLoginIdentifier  = errors.New("phone or email is required")
	ErrInvalidResetToken  = errors.New("invalid or expired reset token")
	ErrNoEmailOnFile      = errors.New("no email address associated with this account")
	ErrInvalidToken       = errors.New("invalid or expired token")
	ErrInsufficientLevel  = errors.New("insufficient role level")
	ErrAccountLocked      = errors.New("account temporarily locked due to too many failed login attempts")
)
