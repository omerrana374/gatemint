package email

import "log"

// NoOpSender logs emails instead of sending them. Used when SES is not configured.
type NoOpSender struct{}

func (n *NoOpSender) Send(to, subject, htmlBody string) error {
	log.Printf("[email:noop] to=%s subject=%q (not sent — no email provider configured)", to, subject)
	return nil
}
