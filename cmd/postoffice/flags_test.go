package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/attest"
	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/resolver"
)

func noEnv(string) string { return "" }

func TestFlagsDefaultToAttested(t *testing.T) {
	o, err := parseFlags([]string{"-domains", "a.test", "-api", "https://post.a.test"}, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if o.registration != office.RegistrationAttested {
		t.Fatalf("default registration %q", o.registration)
	}
	// Without app credentials the office refuses to start rather than
	// opening registration.
	// The error names every flag to set and the modes without an app.
	_, err = o.config()
	for _, want := range []string{"-apple-team-id", "-apple-bundle-id", "-google-client-ids", "-play-package",
		"-play-cert-digests", "-play-service-account", "-registration closed", "-registration open"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("attested without verifiers does not mention %s: %v", want, err)
		}
	}
	for _, mode := range []string{"open", "closed"} {
		o, _ := parseFlags([]string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", mode}, noEnv)
		if _, err := o.config(); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	if _, err := parseFlags([]string{"-api", "x"}, noEnv); err == nil {
		t.Fatal("missing -domains accepted")
	}
	if _, err := parseFlags([]string{"-domains", "a.test", "-api", "x"}, func(n string) string {
		if n == "DEARPOST_DEVICE_LIMIT" {
			return "two"
		}
		return ""
	}); err == nil {
		t.Fatal("bad environment value accepted")
	}
}

func TestFlagsPushGateways(t *testing.T) {
	for _, c := range []struct {
		api, flag, env string
		want           []string
	}{
		{"https://post.a.test", "", "", []string{"https://push.dearpost.app"}},
		{"https://post.a.test", "none", "", nil},
		{"https://post.a.test", "", "none", nil},
		{"https://post.a.test", "https://push.a.test, https://push.dearpost.app", "", []string{"https://push.a.test", "https://push.dearpost.app"}},
		{"https://post.a.test", "", "https://push.a.test", []string{"https://push.a.test"}},
		// A local test, as the scripts of the apps start one.
		{"http://127.0.0.1:8099", "", "", nil},
		{"http://127.0.0.1:8099", "http://127.0.0.1:8100", "", []string{"http://127.0.0.1:8100"}},
	} {
		args := []string{"-domains", "a.test", "-api", c.api, "-registration", "open"}
		if c.flag != "" {
			args = append(args, "-push-gateways", c.flag)
		}
		o, err := parseFlags(args, func(n string) string { return map[string]string{"DEARPOST_PUSH_GATEWAYS": c.env}[n] })
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := o.config()
		if err != nil || !slices.Equal(cfg.PushGateways, c.want) {
			t.Errorf("-api %s, flag %q, env %q: %q (%v), want %q", c.api, c.flag, c.env, cfg.PushGateways, err, c.want)
		}
	}
}

func TestFlagsAttestedConfig(t *testing.T) {
	dir := t.TempDir()
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	p8 := filepath.Join(dir, "AuthKey.p8")
	os.WriteFile(p8, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ = x509.MarshalPKCS8PrivateKey(rsaKey)
	sa, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "office@project.iam.gserviceaccount.com", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://oauth2.googleapis.com/token",
	})
	saFile := filepath.Join(dir, "sa.json")
	os.WriteFile(saFile, sa, 0o600)

	env := map[string]string{
		"DEARPOST_DOMAINS":              "example.org,example.net",
		"DEARPOST_API":                  "https://post.dearpost.app/",
		"DEARPOST_APPLE_TEAM_ID":        "TEAM123456",
		"DEARPOST_APPLE_BUNDLE_ID":      "app.dearpost.ios",
		"DEARPOST_DEVICECHECK_KEY":      p8,
		"DEARPOST_DEVICECHECK_KEY_ID":   "DCKEY12345",
		"DEARPOST_GOOGLE_CLIENT_IDS":    "1-a.apps.googleusercontent.com, 1-b.apps.googleusercontent.com",
		"DEARPOST_PLAY_PACKAGE":         "app.dearpost.android",
		"DEARPOST_PLAY_CERT_DIGESTS":    strings.Repeat("ab:", 31) + "ab",
		"DEARPOST_PLAY_SERVICE_ACCOUNT": saFile,
		"DEARPOST_DEVICE_LIMIT":         "2",
		"DEARPOST_TRUSTED_PROXY":        "127.0.0.1, ::ffff:172.17.0.1, ::1",
		"DEARPOST_DNS_RESOLVER":         "tls://dns.example:853",
	}
	o, err := parseFlags([]string{"-app-attest-env", "development", "-app-attest-categories", "4,2"}, func(n string) string { return env[n] })
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := o.config()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SignIn == nil || cfg.AppAttest == nil || cfg.Play == nil || cfg.DeviceCheck == nil {
		t.Fatalf("verifiers missing: %+v", cfg)
	}
	if cfg.APIBase != "https://post.dearpost.app" || len(cfg.Domains) != 2 || cfg.DeviceLimit != 2 {
		t.Fatalf("config %+v", cfg)
	}
	want := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("172.17.0.1/32"), netip.MustParsePrefix("::1/128")}
	if len(cfg.TrustedProxies) != 3 || cfg.TrustedProxies[0] != want[0] || cfg.TrustedProxies[1] != want[1] || cfg.TrustedProxies[2] != want[2] {
		t.Fatalf("trusted proxies %v", cfg.TrustedProxies)
	}
	if _, ok := cfg.DNS.(*resolver.Resolver); !ok || cfg.LookupDNS != nil {
		t.Fatalf("DNS %T %T", cfg.DNS, cfg.LookupDNS)
	}
	aa, ok := cfg.AppAttest.(*attest.AppAttest)
	if !ok || aa.AppID != "TEAM123456.app.dearpost.ios" || aa.MacAppID != "" || aa.AllowUnknownKeyPolicies {
		t.Fatalf("App Attest %+v", cfg.AppAttest)
	}
	// A Mac app with its own signing identifier; the Mac check of the
	// iPhone app switched off.
	o2, _ := parseFlags([]string{"-apple-mac-signing-id", "app.dearpost.mac", "-app-attest-allow-unknown-key-policies"}, func(n string) string { return env[n] })
	cfg2, err := o2.config()
	if err != nil {
		t.Fatal(err)
	}
	if o3, _ := parseFlags([]string{"-dns-resolver", "a b"}, func(n string) string { return env[n] }); o3 != nil {
		if _, err := o3.config(); err == nil || !strings.Contains(err.Error(), "-dns-resolver") {
			t.Fatalf("bad resolver: %v", err)
		}
	}
	// A plaintext resolver over the network only when allowed.
	if o4, _ := parseFlags([]string{"-dns-resolver", "10.0.0.53"}, func(n string) string { return env[n] }); o4 != nil {
		if _, err := o4.config(); err == nil {
			t.Fatal("plaintext resolver over the network accepted")
		}
	}
	o5, _ := parseFlags([]string{"-dns-resolver", "10.0.0.53", "-dns-resolver-insecure"}, func(n string) string { return env[n] })
	if _, err := o5.config(); err != nil {
		t.Fatalf("plaintext resolver allowed: %v", err)
	}
	// The lookup resolver may be reached in plaintext anywhere, as its
	// answers never count, but it must be another resolver.
	o6, _ := parseFlags([]string{"-dns-lookup-resolver", "10.0.0.53"}, func(n string) string { return env[n] })
	if cfg6, err := o6.config(); err != nil || cfg6.LookupDNS == nil {
		t.Fatalf("lookup resolver: %v", err)
	}
	for _, same := range [][2]string{
		{"127.0.0.1:5300", "127.0.0.1:5300"},
		{"127.0.0.1", "127.0.0.1:53"},
		{"localhost:5300", "127.0.0.1:05300"},
		{"[::1]:53", "localhost"},
		{"tls://dns.example", "DNS.Example.:853"},
	} {
		o7, _ := parseFlags([]string{"-dns-resolver", same[0], "-dns-lookup-resolver", same[1]}, func(n string) string { return env[n] })
		if _, err := o7.config(); err == nil {
			t.Fatalf("the counting resolver %s accepted as the lookup resolver %s", same[0], same[1])
		}
	}
	o7, _ := parseFlags([]string{"-dns-resolver", "127.0.0.1:5300", "-dns-lookup-resolver", "127.0.0.1:53"}, func(n string) string { return env[n] })
	if _, err := o7.config(); err != nil {
		t.Fatalf("another resolver on the same host: %v", err)
	}
	o8, _ := parseFlags([]string{"-dns-lookup-resolver", "a b"}, func(n string) string { return env[n] })
	if _, err := o8.config(); err == nil || !strings.Contains(err.Error(), "-dns-lookup-resolver") {
		t.Fatalf("bad lookup resolver: %v", err)
	}
	if aa := cfg2.AppAttest.(*attest.AppAttest); aa.MacAppID != "TEAM123456.app.dearpost.mac" || !aa.AllowUnknownKeyPolicies {
		t.Fatalf("Mac app %+v", aa)
	}
	cfg.DataDir = t.TempDir()
	off, err := office.New(cfg)
	if err != nil {
		t.Fatalf("office with the attested config: %v", err)
	}
	off.Close()

	for _, bad := range [][]string{
		{"-app-attest-env", "staging"},
		{"-trusted-proxy", "proxy.local"},
		{"-trusted-proxy", "10.0.0.0/8"},    // a range would trust its every host
		{"-proxy-listen", "127.0.0.1:8081"}, // anybody there could name any client
		{"-proxy-listen", "unix:office.sock"},
		{"-proxy-listen", "unix:@office"}, // open to every user of the host
		{"-play-cert-digests", "nothex"},
		{"-devicecheck-key", filepath.Join(dir, "missing.p8")},
		{"-max-addresses-per-account", "0"},
		{"-apple-mac-signing-id", "app.dearpost.ios"},
	} {
		o, err := parseFlags(bad, func(n string) string { return env[n] })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.config(); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestResolvConfServers(t *testing.T) {
	conf := "# generated\nsearch example\nnameserver 127.0.0.53\n  nameserver   ::1\noptions edns0\nnameserver\n"
	if got := resolvConfServers(conf); len(got) != 2 || got[0] != "127.0.0.53" || got[1] != "::1" {
		t.Fatalf("%q", got)
	}
}

// The office takes requests signed for the names of its API, and for now
// those that name none.
func TestFlagsOfSignedHosts(t *testing.T) {
	args := []string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", "open"}
	o, err := parseFlags(args, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := o.config(); err != nil || len(cfg.OtherAPIs) != 0 || cfg.RequireSignedHost {
		t.Fatalf("by default: %q, %v, %v", cfg.OtherAPIs, cfg.RequireSignedHost, err)
	}
	fromEnv := map[string]string{"DEARPOST_API_OTHERS": "https://old.a.test, https://a.test", "DEARPOST_REQUIRE_SIGNED_HOST": "true"}
	flags := append(args, "-api-others", fromEnv["DEARPOST_API_OTHERS"], "-require-signed-host")
	for name, parse := range map[string]func() (*options, error){
		"flags":       func() (*options, error) { return parseFlags(flags, noEnv) },
		"environment": func() (*options, error) { return parseFlags(args, func(n string) string { return fromEnv[n] }) },
	} {
		o, err := parse()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := o.config()
		if err != nil || !slices.Equal(cfg.OtherAPIs, []string{"https://old.a.test", "https://a.test"}) || !cfg.RequireSignedHost {
			t.Errorf("%s: %q, %v, %v", name, cfg.OtherAPIs, cfg.RequireSignedHost, err)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
