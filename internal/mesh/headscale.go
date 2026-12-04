package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	meshTag          = "tag:sindrelink"
	enrollmentKeyTTL = 2 * time.Minute
)

// Headscale issues restricted, one-use registration keys via the REST
// contract verified with Headscale v0.29.7. Store the instance server-side.
type Headscale struct {
	endpoint string
	apiKey   string
	client   *http.Client
}

// NewHeadscale takes a bare HTTPS origin and the server-only management
// credential. roots may be nil to use the system trust store.
func NewHeadscale(origin, apiKey string, roots *x509.CertPool) (*Headscale, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(origin, "#") || apiKey == "" || strings.ContainsAny(apiKey, " \t\r\n") {
		return nil, errors.New("configure a Headscale HTTPS origin and management API key")
	}
	u.Path = "/api/v1/preauthkey"
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return &Headscale{u.String(), apiKey, &http.Client{
		Timeout: 5 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// ExchangeInvite consumes the short code before issuing a provider credential.
// The HTTP POST is not retried: if delivery is ambiguous, its short-lived
// single-use credential expires and the administrator can issue a new code.
func (h *Headscale) ExchangeInvite(ctx context.Context, invites *Invites, code string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := invites.Redeem(code); err != nil {
		return "", err
	}
	return h.issue(ctx)
}

func (h *Headscale) issue(ctx context.Context) (string, error) {
	expires := time.Now().UTC().Truncate(time.Second).Add(enrollmentKeyTTL)
	payload := struct {
		Reusable   bool      `json:"reusable"`
		Ephemeral  bool      `json:"ephemeral"`
		Expiration time.Time `json:"expiration"`
		Tags       []string  `json:"aclTags"`
	}{false, false, expires, []string{meshTag}}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", errors.New("could not encode Headscale request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.endpoint, bytes.NewReader(data))
	if err != nil {
		return "", errors.New("could not create Headscale request")
	}
	req.Header.Set("Authorization", "Bearer "+h.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return "", errors.New("Headscale request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Headscale rejected enrollment (%d)", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || len(b) > 64<<10 {
		return "", errors.New("invalid Headscale enrollment response")
	}
	var out struct {
		PreAuthKey struct {
			Key        string
			Reusable   bool
			Ephemeral  bool
			Used       bool
			Expiration time.Time
			Tags       []string `json:"aclTags"`
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", errors.New("invalid Headscale enrollment response")
	}
	k := out.PreAuthKey
	if !strings.HasPrefix(k.Key, "hskey-auth-") || len(k.Key) > 256 ||
		strings.ContainsAny(k.Key, " *\t\r\n") || k.Reusable || k.Ephemeral || k.Used ||
		!k.Expiration.After(time.Now()) || k.Expiration.After(expires) || !slices.Equal(k.Tags, []string{meshTag}) {
		return "", errors.New("Headscale returned an unexpected enrollment credential")
	}
	return k.Key, nil
}
