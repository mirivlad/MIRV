package diagnostic

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/mirivlad/MIRV/agent/internal/transport"
)

func TestClassifyStableCategories(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{transport.ErrAuthentication, AuthenticationError},
		{transport.ErrForbidden, AuthenticationError},
		{transport.ErrUnexpectedResponse, ServerError},
		{transport.ErrInvalidRemoteConfig, ServerError},
		{transport.ErrCrossOriginRedirect, ConfigurationError},
		{&net.DNSError{Err: "no such host", Name: "mirv.invalid"}, DNSError},
		{context.DeadlineExceeded, NetworkTimeout},
		{errors.New("runtime failure"), RuntimeError},
	}
	for _, test := range cases {
		if got := Classify(test.err); got != test.want {
			t.Errorf("Classify(%v) = %q, want %q", test.err, got, test.want)
		}
	}
	for _, err := range []error{transport.ErrAuthentication, transport.ErrForbidden, &net.DNSError{}, transport.ErrUnexpectedResponse} {
		if !IsDeliveryPending(err) {
			t.Errorf("IsDeliveryPending(%v) = false, want true", err)
		}
	}
	if IsDeliveryPending(errors.New("local failure")) {
		t.Fatal("local failure classified as delivery pending")
	}
}

func TestSafeMessageRedactsSecrets(t *testing.T) {
	secret := "mirva_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	err := errors.New("request failed Authorization: Bearer " + secret + " password=hunter2 token=abc")
	message := SafeMessage(err)
	for _, leaked := range []string{secret, "hunter2", "token=abc"} {
		if strings.Contains(message, leaked) {
			t.Fatalf("SafeMessage leaked %q: %q", leaked, message)
		}
	}
}
