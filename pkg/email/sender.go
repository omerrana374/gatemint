package email

// Sender is the interface for sending transactional emails.
// Swap implementations without touching service code.
type Sender interface {
	Send(to, subject, htmlBody string) error
}
