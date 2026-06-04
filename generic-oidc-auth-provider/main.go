package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	oauth2proxy "github.com/oauth2-proxy/oauth2-proxy/v7"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/validation"
	"github.com/obot-platform/providers/auth-providers-common/pkg/env"
	"github.com/obot-platform/providers/auth-providers-common/pkg/state"
	"github.com/obot-platform/providers/generic-oidc-auth-provider/pkg/profile"
)

type Options struct {
	ClientID     string `env:"OBOT_OIDC_AUTH_PROVIDER_CLIENT_ID"`
	ClientSecret string `env:"OBOT_OIDC_AUTH_PROVIDER_CLIENT_SECRET"`
	// IssuerURL is the OIDC issuer (e.g. https://auth.example.com/realms/myrealm).
	// Endpoints are discovered from {IssuerURL}/.well-known/openid-configuration.
	IssuerURL string `env:"OBOT_OIDC_AUTH_PROVIDER_ISSUER_URL"`
	// Scopes requested at login. "openid" is required; email/profile recommended.
	Scopes string `env:"OBOT_OIDC_AUTH_PROVIDER_SCOPES" default:"openid email profile" optional:"true"`
	// Claim names default to the OIDC spec / common conventions.
	EmailClaim  string `env:"OBOT_OIDC_AUTH_PROVIDER_EMAIL_CLAIM" default:"email" optional:"true"`
	GroupsClaim string `env:"OBOT_OIDC_AUTH_PROVIDER_GROUPS_CLAIM" default:"groups" optional:"true"`
	// AllowUnverifiedEmail lets users without email_verified=true sign in. Many
	// self-hosted IdPs (e.g. Keycloak) do not set email_verified by default.
	AllowUnverifiedEmail string `env:"OBOT_OIDC_AUTH_PROVIDER_ALLOW_UNVERIFIED_EMAIL" default:"true" optional:"true"`
	// GroupAdmin opts in to IdP admin-API group features: enumerating all groups
	// for the admin group picker, and resolving a specific user's memberships.
	// Generic OIDC has no standard endpoint for either, so this is vendor-specific.
	// Set to "keycloak" to enable; it uses the OIDC client's own service account
	// (client_credentials) against the Keycloak Admin API, so the client needs the
	// realm-management roles query-groups and view-users. Leave empty to rely on
	// the token's groups claim only (any OIDC IdP, like the Google/GitHub providers).
	GroupAdmin string `env:"OBOT_OIDC_AUTH_PROVIDER_GROUP_ADMIN" default:"" optional:"true"`

	ObotServerURL            string `env:"OBOT_SERVER_PUBLIC_URL,OBOT_SERVER_URL"`
	PostgresConnectionDSN    string `env:"OBOT_AUTH_PROVIDER_POSTGRES_CONNECTION_DSN" optional:"true"`
	AuthCookieSecret         string `usage:"Secret used to encrypt cookie" env:"OBOT_AUTH_PROVIDER_COOKIE_SECRET"`
	AuthEmailDomains         string `usage:"Email domains allowed for authentication" default:"*" env:"OBOT_AUTH_PROVIDER_EMAIL_DOMAINS"`
	AuthTokenRefreshDuration string `usage:"Duration to refresh auth token after" optional:"true" default:"1h" env:"OBOT_AUTH_PROVIDER_TOKEN_REFRESH_DURATION"`
	LoggingEnabled           string `usage:"Enable oauth2-proxy logging" optional:"true" env:"OBOT_AUTH_PROVIDER_ENABLE_LOGGING"`
}

func main() {
	var opts Options
	if err := env.LoadEnvForStruct(&opts); err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to load options: %v\n", err)
		os.Exit(1)
	}

	if opts.IssuerURL == "" {
		fmt.Printf("ERROR: generic-oidc-auth-provider: OBOT_OIDC_AUTH_PROVIDER_ISSUER_URL is required\n")
		os.Exit(1)
	}

	refreshDuration, err := time.ParseDuration(opts.AuthTokenRefreshDuration)
	if err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to parse token refresh duration: %v\n", err)
		os.Exit(1)
	}

	if refreshDuration < 0 {
		fmt.Printf("ERROR: generic-oidc-auth-provider: token refresh duration must be greater than 0\n")
		os.Exit(1)
	}

	cookieSecret, err := base64.StdEncoding.DecodeString(opts.AuthCookieSecret)
	if err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to decode cookie secret: %v\n", err)
		os.Exit(1)
	}

	legacyOpts := options.NewLegacyOptions()
	legacyOpts.LegacyProvider.ProviderType = "oidc"
	legacyOpts.LegacyProvider.ProviderName = "oidc"
	legacyOpts.LegacyProvider.ClientID = opts.ClientID
	legacyOpts.LegacyProvider.ClientSecret = opts.ClientSecret
	legacyOpts.LegacyProvider.OIDCIssuerURL = opts.IssuerURL
	legacyOpts.LegacyProvider.Scope = opts.Scopes
	legacyOpts.LegacyProvider.OIDCEmailClaim = opts.EmailClaim
	legacyOpts.LegacyProvider.OIDCGroupsClaim = opts.GroupsClaim
	legacyOpts.LegacyProvider.InsecureOIDCAllowUnverifiedEmail = strings.EqualFold(opts.AllowUnverifiedEmail, "true")

	oauthProxyOpts, err := legacyOpts.ToOptions()
	if err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to convert legacy options to new options: %v\n", err)
		os.Exit(1)
	}

	oauthProxyOpts.Server.BindAddress = ""
	oauthProxyOpts.MetricsServer.BindAddress = ""
	if opts.PostgresConnectionDSN != "" {
		oauthProxyOpts.Session.Type = options.PostgresSessionStoreType
		oauthProxyOpts.Session.Postgres.ConnectionDSN = opts.PostgresConnectionDSN
		oauthProxyOpts.Session.Postgres.TableNamePrefix = "oidc_"
	}
	oauthProxyOpts.Cookie.Refresh = refreshDuration
	oauthProxyOpts.Cookie.Name = "obot_access_token"
	oauthProxyOpts.Cookie.Secret = string(bytes.TrimSpace(cookieSecret))
	oauthProxyOpts.Cookie.Secure = strings.HasPrefix(opts.ObotServerURL, "https://")
	oauthProxyOpts.Cookie.CSRFExpire = 30 * time.Minute
	oauthProxyOpts.RawRedirectURL = opts.ObotServerURL + "/"
	if opts.AuthEmailDomains != "" {
		emailDomains := strings.Split(opts.AuthEmailDomains, ",")
		for i := range emailDomains {
			emailDomains[i] = strings.TrimSpace(emailDomains[i])
		}
		oauthProxyOpts.EmailDomains = emailDomains
	}

	loggingEnabled := strings.EqualFold(opts.LoggingEnabled, "true")
	oauthProxyOpts.Logging.RequestEnabled = loggingEnabled
	oauthProxyOpts.Logging.AuthEnabled = loggingEnabled
	oauthProxyOpts.Logging.StandardEnabled = loggingEnabled

	if err = validation.Validate(oauthProxyOpts); err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to validate options: %v\n", err)
		os.Exit(1)
	}

	oauthProxy, err := oauth2proxy.NewOAuthProxy(oauthProxyOpts, oauth2proxy.NewValidator(oauthProxyOpts.EmailDomains, oauthProxyOpts.AuthenticatedEmailsFile))
	if err != nil {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to create oauth2 proxy: %v\n", err)
		os.Exit(1)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "9999"
	}
	listenHost := os.Getenv("OBOT_PROVIDER_LISTEN_HOST")
	if listenHost == "" {
		listenHost = "127.0.0.1"
	}
	addr := net.JoinHostPort(listenHost, port)

	issuerURL := strings.TrimRight(opts.IssuerURL, "/")
	keycloakGroupAdmin := groupAdminEnabled(opts.GroupAdmin)

	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Write(fmt.Appendf(nil, "http://%s", addr))
	})
	mux.HandleFunc("/obot-get-state", state.ObotGetState(oauthProxy))
	mux.HandleFunc("/obot-get-user-info", func(w http.ResponseWriter, r *http.Request) {
		userInfo, err := profile.FetchOIDCProfile(r.Context(), issuerURL, r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to fetch user info: %v", err), http.StatusBadRequest)
			return
		}

		json.NewEncoder(w).Encode(userInfo)
	})
	mux.HandleFunc("/obot-list-auth-groups", func(w http.ResponseWriter, r *http.Request) {
		// All realm groups for the admin group picker. Only meaningful with an IdP
		// admin API (opt-in); generic OIDC has none, so return an empty list and let
		// Obot fall back to the groups it has already discovered.
		groups := state.GroupInfoList{}
		if keycloakGroupAdmin {
			if g, err := listIdPGroupsViaKeycloakAdmin(r.Context(), issuerURL, opts.ClientID, opts.ClientSecret, r.URL.Query().Get("name")); err == nil {
				groups = g
			}
		}
		json.NewEncoder(w).Encode(groups)
	})
	mux.HandleFunc("/obot-list-user-auth-groups", func(w http.ResponseWriter, r *http.Request) {
		if !keycloakGroupAdmin {
			// Generic OIDC has no per-user group endpoint; a user's groups reach Obot
			// through the token's groups claim (surfaced by /obot-get-state), so signal
			// "not implemented" like the Google and GitHub providers do.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var userID string
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			userID = strings.TrimSpace(string(body))
		}
		groups, err := listKeycloakUserGroups(r.Context(), issuerURL, opts.ClientID, opts.ClientSecret, userID)
		if err != nil {
			// Return an error rather than an empty list: Obot reads an empty list as
			// "member of no groups" and deletes the user's memberships, so a transient
			// admin-API failure would wipe them. An error makes Obot skip the sync.
			http.Error(w, fmt.Sprintf("failed to list user groups: %v", err), http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode(groups)
	})
	mux.HandleFunc("/", oauthProxy.ServeHTTP)

	fmt.Printf("listening on %s\n", addr)
	if err := http.ListenAndServe(addr, mux); !errors.Is(err, http.ErrServerClosed) {
		fmt.Printf("ERROR: generic-oidc-auth-provider: failed to listen and serve: %v\n", err)
		os.Exit(1)
	}
}

// groupAdminEnabled reports whether the IdP admin-API group features are opted
// in. The canonical value is the backend name "keycloak"; common truthy values
// are also accepted. Anything unrecognized is off, which only disables group
// enumeration and never blocks login.
func groupAdminEnabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "keycloak", "true", "1", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}

type idpGroup struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Path          string     `json:"path"`
	SubGroupCount int        `json:"subGroupCount"`
	SubGroups     []idpGroup `json:"subGroups"`
}

// keycloakAdmin parses a Keycloak issuer into its base URL and realm and obtains
// a service-account access token via client_credentials. It returns an error for
// non-Keycloak issuers or when no client secret is set, so callers can fall back.
func keycloakAdmin(ctx context.Context, issuer, clientID, clientSecret string) (base, realm, token string, err error) {
	issuer = strings.TrimRight(issuer, "/")
	idx := strings.Index(issuer, "/realms/")
	if idx < 0 || clientSecret == "" {
		return "", "", "", fmt.Errorf("not a keycloak issuer or no client secret")
	}
	base = issuer[:idx]
	realm = issuer[idx+len("/realms/"):]
	if i := strings.IndexByte(realm, '/'); i >= 0 {
		realm = realm[:i]
	}

	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result, _ := io.ReadAll(resp.Body)
		return "", "", "", fmt.Errorf("client_credentials token request returned %d: %s", resp.StatusCode, result)
	}

	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return "", "", "", err
	}
	if tok.AccessToken == "" {
		return "", "", "", fmt.Errorf("no service-account token")
	}
	return base, realm, tok.AccessToken, nil
}

// groupDisplayName renders a Keycloak group path as "parent / child" so nested
// groups read as subgroups in Obot's flat picker (e.g. "offices / engineering").
func groupDisplayName(path, leaf string) string {
	if path == "" {
		return leaf
	}
	return strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", " / ")
}

// keycloakPageSize is the number of groups requested per Keycloak admin API page.
const keycloakPageSize = 100

// fetchKeycloakGroups GETs a Keycloak admin groups endpoint and decodes the list,
// following Keycloak's first/max pagination until a short (final) page is returned
// so results larger than one page are fully enumerated. The endpoint may already
// carry query params (e.g. briefRepresentation, search); paging params are added.
func fetchKeycloakGroups(ctx context.Context, token, endpoint string) ([]idpGroup, error) {
	sep := "&"
	if !strings.Contains(endpoint, "?") {
		sep = "?"
	}

	var all []idpGroup
	for first := 0; ; first += keycloakPageSize {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%sfirst=%d&max=%d", endpoint, sep, first, keycloakPageSize), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode != http.StatusOK {
			result, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("keycloak admin query %s returned %d: %s", endpoint, resp.StatusCode, result)
		}

		var page []idpGroup
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}

		all = append(all, page...)
		if len(page) < keycloakPageSize {
			break
		}
	}
	return all, nil
}

// listIdPGroupsViaKeycloakAdmin enumerates all realm groups through Keycloak's
// Admin API using the OIDC client's service account. Generic OIDC has no group
// listing endpoint, so this is offered for Keycloak to populate Obot's admin
// group picker. Group names are returned as IDs to match the token groups claim.
func listIdPGroupsViaKeycloakAdmin(ctx context.Context, issuer, clientID, clientSecret, search string) (state.GroupInfoList, error) {
	base, realm, token, err := keycloakAdmin(ctx, issuer, clientID, clientSecret)
	if err != nil {
		return nil, err
	}

	groupsURL := fmt.Sprintf("%s/admin/realms/%s/groups?briefRepresentation=true", base, realm)
	if search != "" {
		groupsURL += "&search=" + url.QueryEscape(search)
	}
	roots, err := fetchKeycloakGroups(ctx, token, groupsURL)
	if err != nil {
		return nil, err
	}

	// Keycloak (v23+) does not inline subGroups in the listing — it returns only
	// subGroupCount — so nested groups are fetched via the /children endpoint.
	out := state.GroupInfoList{}
	var walk func([]idpGroup)
	walk = func(gs []idpGroup) {
		for _, g := range gs {
			out = append(out, state.GroupInfo{ID: g.Name, Name: groupDisplayName(g.Path, g.Name)})
			children := g.SubGroups
			if len(children) == 0 && g.SubGroupCount > 0 && g.ID != "" {
				if kids, err := fetchKeycloakGroups(ctx, token, fmt.Sprintf("%s/admin/realms/%s/groups/%s/children?briefRepresentation=true", base, realm, url.PathEscape(g.ID))); err == nil {
					children = kids
				}
			}
			walk(children)
		}
	}
	walk(roots)
	return out, nil
}

// listKeycloakUserGroups returns the groups a specific user (by Keycloak user ID)
// belongs to, via the admin API. Obot calls /obot-list-user-auth-groups to sync a
// user's memberships, so this must return only that user's groups.
func listKeycloakUserGroups(ctx context.Context, issuer, clientID, clientSecret, userID string) (state.GroupInfoList, error) {
	if userID == "" {
		return nil, fmt.Errorf("no user id")
	}

	base, realm, token, err := keycloakAdmin(ctx, issuer, clientID, clientSecret)
	if err != nil {
		return nil, err
	}

	groups, err := fetchKeycloakGroups(ctx, token, fmt.Sprintf("%s/admin/realms/%s/users/%s/groups?briefRepresentation=true", base, realm, url.PathEscape(userID)))
	if err != nil {
		return nil, err
	}

	out := make(state.GroupInfoList, 0, len(groups))
	for _, g := range groups {
		out = append(out, state.GroupInfo{ID: g.Name, Name: groupDisplayName(g.Path, g.Name)})
	}
	return out, nil
}
