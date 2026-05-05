package googleidtoken

import (
	"context"
	"fmt"
	"strings"

	"github.com/aatuh/authflow"
	"google.golang.org/api/idtoken"
)

type Verifier struct {
	Audience string
	validate func(ctx context.Context, credential string, audience string) (*idtoken.Payload, error)
}

func New(audience string) Verifier {
	return Verifier{Audience: audience}
}

func (v Verifier) Verify(ctx context.Context, credential string) (authflow.ExternalIdentity, error) {
	audience := strings.TrimSpace(v.Audience)
	if audience == "" {
		return authflow.ExternalIdentity{}, fmt.Errorf("%w: google audience is required", authflow.ErrConfiguration)
	}
	validate := v.validate
	if validate == nil {
		validate = idtoken.Validate
	}
	payload, err := validate(ctx, strings.TrimSpace(credential), audience)
	if err != nil {
		return authflow.ExternalIdentity{}, fmt.Errorf("%w: %v", authflow.ErrInvalidIdentity, err)
	}
	email, _ := payload.Claims["email"].(string)
	emailVerified, _ := payload.Claims["email_verified"].(bool)
	return authflow.ExternalIdentity{
		Provider:      authflow.ProviderGoogle,
		Subject:       payload.Subject,
		Email:         email,
		EmailVerified: emailVerified,
	}, nil
}
