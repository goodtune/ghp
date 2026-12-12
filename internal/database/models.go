// Package database provides the data access layer for ghp, abstracting over
// PostgreSQL (production) and SQLite (development) backends. It defines the
// Store interface for all database operations, the data models (User,
// GitHubToken, ProxyToken), and the migration system. Both
// drivers are pure Go (no CGO) — SQLite via modernc.org/sqlite and PostgreSQL
// via pgx.
package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/goodtune/ghp/internal/permissions"
)

// ErrNotFound is returned by DeleteApp, UpdateApp, UpdateProxyTokenAppID, and
// UpdateProxyTokenScopes when the target record does not exist. Other mutating
// operations (RevokeProxyToken) and all read operations (Get*, List*) do not
// wrap ErrNotFound — reads return (nil, nil) for missing records. Callers can
// distinguish "not found" from other errors using errors.Is(err, ErrNotFound).
var ErrNotFound = errors.New("not found")

// DefaultTokenType is the default ProxyToken.TokenType used when none is
// specified at creation time. This mirrors token.TokenTypeProxy but is
// defined here to avoid a circular import (token → database).
const DefaultTokenType = "proxy"

// App represents a GitHub App configured in the proxy.
type App struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	AppID        int64     `json:"app_id"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	PrivateKey   string    `json:"private_key"`
	BaseURL      string    `json:"base_url"`
	IsDefault    bool      `json:"is_default"`
	// WebhookSecret is the encrypted GitHub webhook secret used to verify
	// X-Hub-Signature-256 on deliveries targeting this app. Empty when the
	// app has no webhook secret configured.
	WebhookSecret string    `json:"webhook_secret"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// User represents a ghp user authenticated via GitHub OAuth.
type User struct {
	ID             string    `json:"id"`
	GitHubID       int64     `json:"github_id"`
	GitHubUsername  string    `json:"github_username"`
	GitHubEmail    string    `json:"github_email"`
	Role           string    `json:"role"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// GitHubToken stores an encrypted GitHub OAuth token pair.
type GitHubToken struct {
	ID                    string    `json:"id"`
	UserID                string    `json:"user_id"`
	AppID                 *string   `json:"app_id,omitempty"`
	AccessToken           string    `json:"access_token"`
	RefreshToken          string    `json:"refresh_token"`
	AccessTokenExpiresAt  time.Time `json:"access_token_expires_at"`
	RefreshTokenExpiresAt time.Time `json:"refresh_token_expires_at"`
	Scopes                string    `json:"scopes"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// ProxyToken represents a ghx_ or gha_ token issued to agents.
type ProxyToken struct {
	ID             string          `json:"id"`
	TokenHash      string          `json:"-"`
	TokenPrefix    string          `json:"token_prefix"`
	TokenType      string          `json:"token_type"`
	AppID          *string         `json:"app_id,omitempty"`
	UserID         *string         `json:"user_id,omitempty"`
	GitHubTokenID  *string         `json:"github_token_id,omitempty"`
	InstallationID *int64          `json:"installation_id,omitempty"`
	Repositories   json.RawMessage `json:"repositories"`
	Scopes         json.RawMessage `json:"scopes"`
	// PushRefs restricts which branch refs the token may write (exact refs or
	// prefixes ending in "*"; see internal/refpolicy). Empty means no push
	// restriction. It is ghp's alone and is never sent to GitHub.
	PushRefs  PushRefs   `json:"push_refs"`
	SessionID string     `json:"session_id"`
	ExpiresAt *time.Time `json:"expires_at"` // nil means no expiry.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// PushRefs is a token's push_refs list. It always encodes as a JSON array,
// "[]" when empty, so that API responses echo the field even when it is unset
// and issuers can tell that the server applied (or did not apply) it.
type PushRefs []string

// MarshalJSON encodes a nil PushRefs as [] rather than null.
func (p PushRefs) MarshalJSON() ([]byte, error) {
	if p == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]string(p))
}

// ParsePushRefs decodes a stored push_refs value. An empty string or JSON
// null decodes to an empty list.
func ParsePushRefs(data string) (PushRefs, error) {
	if data == "" || data == "null" {
		return PushRefs{}, nil
	}
	var p []string
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		return nil, fmt.Errorf("parsing push_refs: %w", err)
	}
	if p == nil {
		p = []string{}
	}
	return PushRefs(p), nil
}

// encodePushRefs encodes push_refs for storage, "[]" when empty.
func encodePushRefs(p PushRefs) (string, error) {
	b, err := p.MarshalJSON()
	if err != nil {
		return "", fmt.Errorf("marshaling push_refs: %w", err)
	}
	return string(b), nil
}

// Scopes represents a map of permission to access level.
type Scopes map[string]string

// ParseScopes parses a JSON-encoded scopes value.
func ParseScopes(data json.RawMessage) (Scopes, error) {
	var s Scopes
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return s, nil
}

// HasPermission checks if the scopes include the given permission at the required level.
// A "write" scope also grants "read" access. The enforcement aliases in
// permissions.Grants apply (workflows:read grants actions:read; the
// projects enforcement name is satisfied by repository_projects or
// organization_projects).
func (s Scopes) HasPermission(permission, level string) bool {
	return permissions.Grants(s, permission, level)
}

// CachedRepository represents a repository whose git clone/fetch operations
// are cached locally by the proxy.
type CachedRepository struct {
	ID              string    `json:"id"`
	Owner           string    `json:"owner"`
	Name            string    `json:"name"`
	Enabled         bool      `json:"enabled"`
	TimeoutSeconds  *int      `json:"timeout_seconds,omitempty"`
	MaxCacheSizeMB  *int      `json:"max_cache_size_mb,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Forward proxy ruleset routing algorithms. The DB CHECK constraint enforces
// these values; keep them in sync.
const (
	ForwardProxyAlgoRoundRobin = "round_robin"
	ForwardProxyAlgoWeighted   = "weighted"
	ForwardProxyAlgoSticky     = "sticky"
)

// Forward proxy rule types. A rule binds a ruleset to the traffic it should
// route: the whole system, a GitHub App record, a specific proxy token, a
// client source network, or ghp's own control-plane traffic (OAuth flows and
// token refresh, App installation token minting, username resolution, release
// redirect HEAD probes).
const (
	ForwardProxyRuleSystem  = "system"
	ForwardProxyRuleApp     = "app"
	ForwardProxyRuleToken   = "token"
	ForwardProxyRuleNet     = "net"
	ForwardProxyRuleControl = "control"
)

// ForwardProxyEntry is a single upstream forward proxy target within a
// ruleset. Weight is only meaningful for the weighted and sticky algorithms;
// a zero weight is normalized to 1 at validation time.
type ForwardProxyEntry struct {
	URL    string `json:"url"`
	Weight int    `json:"weight"`
}

// ForwardProxyRule binds a ruleset to matching traffic. Value is empty for
// "system" and "control" rules, an App record UUID for "app" rules, a
// ProxyToken UUID for "token" rules, and a CIDR (e.g. "10.1.0.0/16") for
// "net" rules.
//
// IncludeNonGitHub is only meaningful on "control" rules: when true, ghp's
// control calls that target non-GitHub hosts (currently release redirect
// HEAD probes against the operator's mirror) are routed through the control
// ruleset like GitHub-destined control traffic. When false (the default),
// those calls are sent direct — mirrors are typically internal, so no
// forward proxy (not even the ambient environment) is applied.
type ForwardProxyRule struct {
	Type             string `json:"type"`
	Value            string `json:"value,omitempty"`
	IncludeNonGitHub bool   `json:"include_non_github,omitempty"`
}

// ForwardProxyRuleset groups a set of upstream forward proxies with a routing
// algorithm and the rules that select which traffic egresses through them.
// Rulesets are runtime configuration: they live in the database and are
// managed through the admin API, not the config file.
type ForwardProxyRuleset struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Algorithm   string              `json:"algorithm"`
	Proxies     []ForwardProxyEntry `json:"proxies"`
	Rules       []ForwardProxyRule  `json:"rules"`
	Enabled     bool                `json:"enabled"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
}

// encodeForwardProxyFields serializes the Proxies and Rules slices to JSON for
// SQL storage. Nil slices encode as "[]" so the columns never hold SQL NULL or
// the JSON literal null.
func encodeForwardProxyFields(rs *ForwardProxyRuleset) (proxies string, rules string, err error) {
	p := rs.Proxies
	if p == nil {
		p = []ForwardProxyEntry{}
	}
	r := rs.Rules
	if r == nil {
		r = []ForwardProxyRule{}
	}
	pb, err := json.Marshal(p)
	if err != nil {
		return "", "", err
	}
	rb, err := json.Marshal(r)
	if err != nil {
		return "", "", err
	}
	return string(pb), string(rb), nil
}

// decodeForwardProxyFields populates the Proxies and Rules slices from their
// JSON column values. Missing/empty values decode to empty (non-nil) slices.
func decodeForwardProxyFields(rs *ForwardProxyRuleset, proxies, rules string) error {
	rs.Proxies = make([]ForwardProxyEntry, 0)
	rs.Rules = make([]ForwardProxyRule, 0)
	if proxies != "" {
		if err := json.Unmarshal([]byte(proxies), &rs.Proxies); err != nil {
			return err
		}
	}
	if rules != "" {
		if err := json.Unmarshal([]byte(rules), &rs.Rules); err != nil {
			return err
		}
	}
	return nil
}

// Session represents a persisted browser/CLI session. The bearer token
// presented in the Authorization header (or the ghp_session cookie) is
// hashed with SHA-256 before being looked up here, so the database never
// holds raw bearer tokens.
type Session struct {
	TokenHash string    `json:"-"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// OAuthStateKind identifies which OAuth flow an oauth_states row belongs to.
const (
	OAuthStateKindLogin  = "login"
	OAuthStateKindBroker = "broker"
)

// OAuthState captures the per-row payload for an in-flight OAuth state. The
// Kind field selects which payload columns are meaningful: "login" uses
// ReturnTo; "broker" uses BrokerRedirectURI and BrokerDownstreamState.
type OAuthState struct {
	State                 string    `json:"state"`
	Kind                  string    `json:"kind"`
	ReturnTo              string    `json:"return_to"`
	BrokerRedirectURI     string    `json:"broker_redirect_uri"`
	BrokerDownstreamState string    `json:"broker_downstream_state"`
	ExpiresAt             time.Time `json:"expires_at"`
	CreatedAt             time.Time `json:"created_at"`
}

// DeviceAuthStatusPending, DeviceAuthStatusApproved, DeviceAuthStatusDenied
// are the lifecycle states of a CLI device-authorization request. The DB
// CHECK constraint enforces these values; keep them in sync.
const (
	DeviceAuthStatusPending  = "pending"
	DeviceAuthStatusApproved = "approved"
	DeviceAuthStatusDenied   = "denied"
)

// DeviceAuth represents an in-flight CLI device-authorization request. It is
// persisted across the four round-trips that make up the flow (start, poll,
// browser verify, browser decision) so that the request survives load
// balancing in HA deployments — every ghp instance reads the same row.
//
// Lifecycle:
//   - created with Status=pending by POST /cli/auth/device
//   - transitions to approved or denied by POST /cli/auth/decision
//   - deleted by the polling endpoint once the CLI receives the token, or
//     by the cleanup goroutine after ExpiresAt passes
type DeviceAuth struct {
	DeviceCode   string     `json:"device_code"`
	UserCode     string     `json:"user_code"`
	Status       string     `json:"status"`
	SessionToken string     `json:"session_token,omitempty"`
	Username     string     `json:"username,omitempty"`
	LastPolledAt *time.Time `json:"last_polled_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Store defines the database operations for ghp.
type Store interface {
	// Apps
	CreateApp(ctx context.Context, app *App) error
	GetAppByID(ctx context.Context, id string) (*App, error)
	GetDefaultApp(ctx context.Context) (*App, error)
	ListApps(ctx context.Context) ([]*App, error)
	UpdateApp(ctx context.Context, app *App) error
	DeleteApp(ctx context.Context, id string) error
	// SetDefaultApp atomically marks appID as the default and clears the
	// default flag on all other apps. For SQL backends this runs inside a
	// transaction; for Vault the new default is set before clearing the old
	// one so that a partial failure never leaves the system with no default.
	// Returns ErrNotFound if appID does not exist.
	SetDefaultApp(ctx context.Context, appID string) error

	// Users
	UpsertUser(ctx context.Context, user *User) error
	GetUserByGitHubID(ctx context.Context, githubID int64) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)
	ListUsers(ctx context.Context) ([]*User, error)
	SyncAdminRoles(ctx context.Context, adminUsernames []string) error

	// GitHub tokens
	UpsertGitHubToken(ctx context.Context, token *GitHubToken) error
	GetGitHubToken(ctx context.Context, userID string) (*GitHubToken, error)
	GetGitHubTokenByID(ctx context.Context, id string) (*GitHubToken, error)

	// Proxy tokens
	CreateProxyToken(ctx context.Context, token *ProxyToken) error
	GetProxyTokenByHash(ctx context.Context, hash string) (*ProxyToken, error)
	GetProxyTokenByID(ctx context.Context, id string) (*ProxyToken, error)
	ListProxyTokens(ctx context.Context, userID string) ([]*ProxyToken, error)
	ListAllProxyTokens(ctx context.Context) ([]*ProxyToken, error)
	ListActiveProxyTokens(ctx context.Context) ([]*ProxyToken, error)
	RevokeProxyToken(ctx context.Context, id string) error
	UpdateProxyTokenAppID(ctx context.Context, id string, appID string) error
	// UpdateProxyTokenScopes updates the repositories, scopes and push_refs of
	// an existing proxy token in one write. Returns ErrNotFound if the token
	// does not exist.
	UpdateProxyTokenScopes(ctx context.Context, id string, repositories json.RawMessage, scopes json.RawMessage, pushRefs PushRefs) error
	// DeleteExpiredProxyTokens hard-deletes proxy tokens that have been
	// expired or revoked for longer than olderThan.  It returns the number
	// of rows deleted.  Tokens with no expiry (expires_at IS NULL) are only
	// deleted when they have been revoked.  olderThan must be > 0; a zero
	// or negative value is rejected to prevent accidentally deleting active
	// tokens with a future cutoff.
	DeleteExpiredProxyTokens(ctx context.Context, olderThan time.Duration) (int64, error)

	// Cached repositories
	CreateCachedRepository(ctx context.Context, repo *CachedRepository) error
	GetCachedRepositoryByID(ctx context.Context, id string) (*CachedRepository, error)
	GetCachedRepositoryByOwnerName(ctx context.Context, owner, name string) (*CachedRepository, error)
	ListCachedRepositories(ctx context.Context) ([]*CachedRepository, error)
	UpdateCachedRepository(ctx context.Context, repo *CachedRepository) error
	DeleteCachedRepository(ctx context.Context, id string) error

	// Forward proxy rulesets (runtime egress routing configuration).
	//
	// CreateForwardProxyRuleset inserts a new ruleset. The Name must be
	// unique; violations surface as a backend-specific unique-constraint or
	// "already exists" error.
	CreateForwardProxyRuleset(ctx context.Context, rs *ForwardProxyRuleset) error
	// GetForwardProxyRulesetByID returns the ruleset with the given ID.
	// Returns wrapped ErrNotFound if it does not exist.
	GetForwardProxyRulesetByID(ctx context.Context, id string) (*ForwardProxyRuleset, error)
	// GetForwardProxyRulesetByName returns the ruleset with the given name,
	// or (nil, nil) if it does not exist.
	GetForwardProxyRulesetByName(ctx context.Context, name string) (*ForwardProxyRuleset, error)
	// ListForwardProxyRulesets returns all rulesets ordered by name.
	ListForwardProxyRulesets(ctx context.Context) ([]*ForwardProxyRuleset, error)
	// UpdateForwardProxyRuleset persists all mutable fields of rs. Returns
	// ErrNotFound if the ruleset does not exist.
	UpdateForwardProxyRuleset(ctx context.Context, rs *ForwardProxyRuleset) error
	// DeleteForwardProxyRuleset removes a ruleset by ID. Returns ErrNotFound
	// if the ruleset does not exist.
	DeleteForwardProxyRuleset(ctx context.Context, id string) error

	// Sessions (browser cookie / CLI bearer).
	//
	// CreateSession persists a new session keyed by the SHA-256 hash of the
	// raw bearer token. Callers retain the raw token and present it on
	// subsequent requests; the DB never holds the unhashed value.
	CreateSession(ctx context.Context, s *Session) error
	// GetSessionByTokenHash returns the session for the given hash, or
	// wrapped ErrNotFound if the hash is unknown or its ExpiresAt has
	// passed.
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error)
	// DeleteSession removes the session for the given token hash. No-op
	// (no error) if the row does not exist.
	DeleteSession(ctx context.Context, tokenHash string) error
	// DeleteExpiredSessions removes sessions past their ExpiresAt. Returns
	// the number of rows deleted.
	DeleteExpiredSessions(ctx context.Context) (int64, error)

	// In-flight OAuth state tokens (one-time use, short-lived).
	//
	// CreateOAuthState persists a new state row.
	CreateOAuthState(ctx context.Context, s *OAuthState) error
	// ConsumeOAuthState atomically reads and deletes the state row matching
	// state and kind. Returns wrapped ErrNotFound if the state is unknown,
	// expired, or of a different kind. The atomic consume prevents a state
	// from being replayed if the same callback fires twice.
	ConsumeOAuthState(ctx context.Context, state, kind string) (*OAuthState, error)
	// DeleteExpiredOAuthStates removes oauth_states rows past their
	// ExpiresAt. Returns the number of rows deleted.
	DeleteExpiredOAuthStates(ctx context.Context) (int64, error)

	// CLI device-authorization requests.
	//
	// CreateDeviceAuth inserts a new pending request. It must reject duplicate
	// device_code or user_code values at the database level.
	CreateDeviceAuth(ctx context.Context, da *DeviceAuth) error
	// GetDeviceAuthByDeviceCode looks up a request by the long polling
	// secret. Returns wrapped ErrNotFound if absent. Implementations also
	// return ErrNotFound when the row exists but is past its ExpiresAt — the
	// poll endpoint and cleanup goroutine should treat those identically.
	GetDeviceAuthByDeviceCode(ctx context.Context, deviceCode string) (*DeviceAuth, error)
	// GetDeviceAuthByUserCode is the verification page's lookup. Same
	// not-found / expiry semantics as GetDeviceAuthByDeviceCode.
	GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*DeviceAuth, error)
	// UpdateDeviceAuth persists the in-memory mutation back to storage.
	// Returns ErrNotFound if the device_code does not exist.
	UpdateDeviceAuth(ctx context.Context, da *DeviceAuth) error
	// DeleteDeviceAuth removes a row by device_code. It is a no-op (no error)
	// if the row does not exist; the polling endpoint deletes after handing
	// the token to the CLI and races with the cleanup goroutine.
	DeleteDeviceAuth(ctx context.Context, deviceCode string) error
	// DeleteExpiredDeviceAuths removes all rows whose ExpiresAt is in the
	// past. Returns the number of rows deleted.
	DeleteExpiredDeviceAuths(ctx context.Context) (int64, error)

	// Lifecycle
	Close() error
}

