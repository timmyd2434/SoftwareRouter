package main

import (
	"strings"
	"testing"
)

func TestBuildUnboundDropIn(t *testing.T) {
	cfg := Config{
		DNSPrivacy: DNSPrivacyConfig{
			Enabled:  true,
			Provider: "cloudflare",
			Mode:     "dot",
		},
	}

	chained := buildUnboundDropIn(cfg, 5335)
	for _, want := range []string{
		"interface: 127.0.0.1",
		"port: 5335",
		"access-control: 127.0.0.0/8 allow",
		"forward-tls-upstream: yes",
		"1.1.1.1@853#cloudflare-dns.com",
	} {
		if !strings.Contains(chained, want) {
			t.Fatalf("expected %q in chained Unbound config, got:\n%s", want, chained)
		}
	}

	standalone := buildUnboundDropIn(Config{}, 0)
	if strings.Contains(standalone, "port: 5335") {
		t.Fatalf("did not expect port 5335 in standalone config:\n%s", standalone)
	}
	if strings.Contains(standalone, "forward-tls-upstream") {
		t.Fatalf("did not expect DoT forward-zone when DNSPrivacy is disabled:\n%s", standalone)
	}
}
