package tlsroots

import (
	"crypto/tls"
	"testing"
)

func TestTLSConfigRequiresTLS12AndHasRoots(t *testing.T) {
	configuration, err := TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if configuration.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d, want TLS 1.2", configuration.MinVersion)
	}
	if configuration.RootCAs == nil {
		t.Fatal("RootCAs is nil")
	}
	transport, err := Transport()
	if err != nil {
		t.Fatal(err)
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("transport does not use the TLS configuration")
	}
	if transport.Proxy == nil {
		t.Fatal("transport lost proxy support")
	}
}
