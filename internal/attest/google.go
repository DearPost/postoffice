package attest

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ServiceAccount obtains OAuth 2.0 access tokens for a Google service
// account with the JWT bearer grant (RFC 7523, section 2.1), as Google
// describes in "Using OAuth 2.0 for Server to Server Applications". Tokens
// are cached until five minutes before they expire; concurrent callers share
// one request.
type ServiceAccount struct {
	Email    string
	KeyID    string
	Key      *rsa.PrivateKey
	TokenURI string
	Scopes   []string
	Client   *http.Client
	Now      func() time.Time

	mu       sync.Mutex
	token    string
	expires  time.Time
	inflight chan struct{}
	lastErr  error
}

// PlayIntegrityScope is the OAuth scope of the Play Integrity API.
const PlayIntegrityScope = "https://www.googleapis.com/auth/playintegrity"

type serviceAccountFile struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	TokenURI     string `json:"token_uri"`
}

// LoadServiceAccount reads a service account key file as downloaded from
// the Google Cloud console.
func LoadServiceAccount(path string, scopes ...string) (*ServiceAccount, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseServiceAccount(raw, scopes...)
}

// ParseServiceAccount parses the JSON of a service account key file.
func ParseServiceAccount(raw []byte, scopes ...string) (*ServiceAccount, error) {
	var f serviceAccountFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("attest: service account file: %w", err)
	}
	if f.Type != "service_account" || f.ClientEmail == "" || f.PrivateKey == "" {
		return nil, errors.New("attest: not a service account key file")
	}
	block, _ := pem.Decode([]byte(f.PrivateKey))
	if block == nil {
		return nil, errors.New("attest: service account key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("attest: service account key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("attest: service account key is not RSA")
	}
	if f.TokenURI == "" {
		f.TokenURI = "https://oauth2.googleapis.com/token"
	}
	if u, err := url.Parse(f.TokenURI); err != nil || (u.Scheme != "https" && u.Hostname() != "127.0.0.1") {
		return nil, errors.New("attest: service account token_uri must be https")
	}
	return &ServiceAccount{Email: f.ClientEmail, KeyID: f.PrivateKeyID, Key: rk, TokenURI: f.TokenURI, Scopes: scopes}, nil
}

// AccessToken returns a valid access token.
func (s *ServiceAccount) AccessToken(ctx context.Context) (string, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	s.mu.Lock()
	if s.token != "" && now().Before(s.expires.Add(-5*time.Minute)) {
		t := s.token
		s.mu.Unlock()
		return t, nil
	}
	if ch := s.inflight; ch != nil {
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return "", unavailable("waiting for an access token", ctx.Err())
		}
		s.mu.Lock()
		t, err := s.token, s.lastErr
		s.mu.Unlock()
		if t == "" && err == nil {
			err = unavailable("no access token", nil)
		}
		if err != nil {
			return "", err
		}
		return t, nil
	}
	ch := make(chan struct{})
	s.inflight = ch
	s.mu.Unlock()
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	token, ttl, err := s.fetch(fctx, now())
	cancel()
	s.mu.Lock()
	s.inflight = nil
	close(ch)
	s.lastErr = err
	if err == nil {
		s.token, s.expires = token, now().Add(ttl)
	}
	s.mu.Unlock()
	return token, err
}

func (s *ServiceAccount) fetch(ctx context.Context, now time.Time) (string, time.Duration, error) {
	assertion, err := signJWT(s.Key, s.KeyID, map[string]any{
		"iss":   s.Email,
		"scope": strings.Join(s.Scopes, " "),
		"aud":   s.TokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", 0, unavailable("sign token request", err)
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, unavailable("token request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: fetchTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, unavailable("token request", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", 0, unavailable("token response", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, unavailable(fmt.Sprintf("token request: HTTP %d", resp.StatusCode), nil)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || !strings.EqualFold(tr.TokenType, "Bearer") {
		return "", 0, unavailable("bad token response", err)
	}
	ttl := time.Duration(tr.ExpiresIn) * time.Second
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	return tr.AccessToken, ttl, nil
}
