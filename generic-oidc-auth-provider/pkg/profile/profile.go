package profile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// OIDCProfile mirrors the Google provider's user-info shape (id/email/...) plus
// the OIDC-standard groups claim, so Obot consumes it uniformly.
type OIDCProfile struct {
	ID                string   `json:"id"`
	Sub               string   `json:"sub"`
	Email             string   `json:"email"`
	VerifiedEmail     bool     `json:"verified_email"`
	Name              string   `json:"name"`
	GivenName         string   `json:"given_name"`
	FamilyName        string   `json:"family_name"`
	PreferredUsername string   `json:"preferred_username"`
	Picture           string   `json:"picture"`
	Groups            []string `json:"groups,omitempty"`
}

// FetchOIDCProfile discovers the issuer's userinfo endpoint and fetches the
// caller's claims using the provided Authorization header value.
func FetchOIDCProfile(ctx context.Context, issuer, accessToken string) (*OIDCProfile, error) {
	userinfoURL, err := discoverUserinfo(ctx, issuer)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", accessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("unexpected status code: %d: %s", resp.StatusCode, result)
	}

	// email_verified may be a bool or a string depending on the IdP, so decode it
	// leniently. groups is the common (non-standard) claim Obot uses for groups.
	var raw struct {
		Sub               string          `json:"sub"`
		Email             string          `json:"email"`
		EmailVerified     json.RawMessage `json:"email_verified"`
		Name              string          `json:"name"`
		GivenName         string          `json:"given_name"`
		FamilyName        string          `json:"family_name"`
		PreferredUsername string          `json:"preferred_username"`
		Picture           string          `json:"picture"`
		Groups            []string        `json:"groups"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	return &OIDCProfile{
		ID:                raw.Sub,
		Sub:               raw.Sub,
		Email:             raw.Email,
		VerifiedEmail:     parseVerified(raw.EmailVerified),
		Name:              raw.Name,
		GivenName:         raw.GivenName,
		FamilyName:        raw.FamilyName,
		PreferredUsername: raw.PreferredUsername,
		Picture:           raw.Picture,
		Groups:            raw.Groups,
	}, nil
}

// discoverUserinfo resolves the userinfo endpoint from the issuer's OIDC
// discovery document.
func discoverUserinfo(ctx context.Context, issuer string) (string, error) {
	discoveryURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("unexpected status code: %d: %s", resp.StatusCode, result)
	}

	var doc struct {
		UserinfoEndpoint string `json:"userinfo_endpoint"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", err
	}
	if doc.UserinfoEndpoint == "" {
		return "", fmt.Errorf("discovery document at %s has no userinfo_endpoint", discoveryURL)
	}
	return doc.UserinfoEndpoint, nil
}

// parseVerified decodes an email_verified claim that may be a bool or a string.
func parseVerified(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "true"
	}
	return false
}
