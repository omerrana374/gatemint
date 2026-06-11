package email

import (
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ses"
	"github.com/aws/aws-sdk-go-v2/service/ses/types"
	"context"
)

type sesSender struct {
	client    *ses.Client
	fromEmail string
}

// NewSESSender creates an email sender backed by AWS SES.
// Reads AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, SES_FROM_EMAIL from env.
func NewSESSender() (Sender, error) {
	region := getEnv("AWS_REGION", "us-east-1")
	from := getEnv("SES_FROM_EMAIL", "")
	if from == "" {
		return nil, fmt.Errorf("SES_FROM_EMAIL env var is required")
	}

	client := ses.New(ses.Options{
		Region: region,
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(
			os.Getenv("AWS_ACCESS_KEY_ID"),
			os.Getenv("AWS_SECRET_ACCESS_KEY"),
			"",
		)),
	})

	return &sesSender{client: client, fromEmail: from}, nil
}

func (s *sesSender) Send(to, subject, htmlBody string) error {
	_, err := s.client.SendEmail(context.Background(), &ses.SendEmailInput{
		Source: aws.String(s.fromEmail),
		Destination: &types.Destination{
			ToAddresses: []string{to},
		},
		Message: &types.Message{
			Subject: &types.Content{Data: aws.String(subject)},
			Body: &types.Body{
				Html: &types.Content{Data: aws.String(htmlBody)},
			},
		},
	})
	return err
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
