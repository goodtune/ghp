package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// gitHub talks to GitHub for the shim: App JWTs, installation tokens, the
// user authorisation and narrowed (scoped) user tokens. Token values never
// appear in its errors.
type gitHub struct {
	api          string // https://api.github.com
	web          string // https://github.com
	appID        int64
	clientID     string
	clientSecret string
	key          *rsa.PrivateKey
	hc           *http.Client
	now          func() time.Time
}

// minted is a native token and when GitHub says it expires.
type minted struct {
	token     string
	expiresAt time.Time
}

// apiError is a GitHub refusal: its status and its (token-free) message.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("GitHub answered %d: %s", e.Status, e.Message) }

func parsePrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("private key: no PEM block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key: not an RSA key")
	}
	return rk, nil
}

// appJWT signs a GitHub App JWT (RS256), valid for nine minutes.
func (g *gitHub) appJWT() (string, error) {
	if g.key == nil {
		return "", errors.New("no App private key configured")
	}
	now := g.now()
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(g.appID, 10),
	})
	signing := head + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// call sends a request to GitHub and decodes a JSON response into out.
func (g *gitHub) call(ctx context.Context, method, rawURL string, auth func(*http.Request), body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "ghp-rigsandbox")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != nil {
		auth(req)
	}
	resp, err := g.hc.Do(req)
	if err != nil {
		// url.Error names the method and URL only.
		return 0, fmt.Errorf("%s %s: %w", method, req.URL.Path, errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &m)
		return resp.StatusCode, &apiError{Status: resp.StatusCode, Message: m.Message}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: decode: %w", method, req.URL.Path, err)
		}
	}
	return resp.StatusCode, nil
}

func bearer(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func (g *gitHub) basicClient(r *http.Request) { r.SetBasicAuth(g.clientID, g.clientSecret) }

// checkApp confirms the private key belongs to the configured App ID.
func (g *gitHub) checkApp(ctx context.Context) error {
	jwt, err := g.appJWT()
	if err != nil {
		return err
	}
	var app struct {
		ID       int64  `json:"id"`
		ClientID string `json:"client_id"`
	}
	if _, err := g.call(ctx, http.MethodGet, g.api+"/app", bearer(jwt), nil, &app); err != nil {
		return fmt.Errorf("GET /app: %w", err)
	}
	if app.ID != g.appID {
		return fmt.Errorf("GET /app: the private key belongs to App %d, not %d", app.ID, g.appID)
	}
	if app.ClientID != "" && g.clientID != "" && app.ClientID != g.clientID {
		return errors.New("GET /app: the App's client ID differs from the configured one")
	}
	return nil
}

// installationAccount returns the login of the account the installation is on.
func (g *gitHub) installationAccount(ctx context.Context, id int64) (string, error) {
	jwt, err := g.appJWT()
	if err != nil {
		return "", err
	}
	var inst struct {
		Account struct {
			Login string `json:"login"`
		} `json:"account"`
	}
	if _, err := g.call(ctx, http.MethodGet, fmt.Sprintf("%s/app/installations/%d", g.api, id), bearer(jwt), nil, &inst); err != nil {
		return "", fmt.Errorf("GET installation %d: %w", id, err)
	}
	if inst.Account.Login == "" {
		return "", fmt.Errorf("installation %d has no account login", id)
	}
	return inst.Account.Login, nil
}

type tokenResp struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

func (t tokenResp) minted(fallback time.Time) (minted, error) {
	if t.Token == "" {
		return minted{}, errors.New("GitHub returned no token")
	}
	exp := fallback
	if t.ExpiresAt != "" {
		p, err := time.Parse(time.RFC3339, t.ExpiresAt)
		if err != nil {
			return minted{}, fmt.Errorf("expires_at: %w", err)
		}
		exp = p
	}
	return minted{token: t.Token, expiresAt: exp}, nil
}

// mintInstallation mints an installation token narrowed to repos (bare
// names) and permissions. Empty lists mean the installation's full reach.
func (g *gitHub) mintInstallation(ctx context.Context, installationID int64, repos []string, perms map[string]string) (minted, error) {
	jwt, err := g.appJWT()
	if err != nil {
		return minted{}, err
	}
	body := map[string]any{}
	if len(repos) > 0 {
		body["repositories"] = repos
	}
	if len(perms) > 0 {
		body["permissions"] = perms
	}
	var tr tokenResp
	if _, err := g.call(ctx, http.MethodPost, fmt.Sprintf("%s/app/installations/%d/access_tokens", g.api, installationID), bearer(jwt), body, &tr); err != nil {
		return minted{}, err
	}
	return tr.minted(g.now().Add(time.Hour))
}

// mintScoped narrows the parent user token to target, repos and perms
// (POST /applications/{client_id}/token/scoped).
func (g *gitHub) mintScoped(ctx context.Context, parent minted, target string, repos []string, perms map[string]string) (minted, error) {
	body := map[string]any{"access_token": parent.token, "target": target}
	if len(repos) > 0 {
		body["repositories"] = repos
	}
	if len(perms) > 0 {
		body["permissions"] = perms
	}
	var tr tokenResp
	if _, err := g.call(ctx, http.MethodPost, g.api+"/applications/"+url.PathEscape(g.clientID)+"/token/scoped", g.basicClient, body, &tr); err != nil {
		return minted{}, err
	}
	return tr.minted(parent.expiresAt)
}

// revokeInstallationToken revokes an installation token (DELETE /installation/token).
func (g *gitHub) revokeInstallationToken(ctx context.Context, tok string) error {
	_, err := g.call(ctx, http.MethodDelete, g.api+"/installation/token", bearer(tok), nil, nil)
	return err
}

// revokeUserToken revokes a user token, scoped or not (DELETE /applications/{client_id}/token).
func (g *gitHub) revokeUserToken(ctx context.Context, tok string) error {
	_, err := g.call(ctx, http.MethodDelete, g.api+"/applications/"+url.PathEscape(g.clientID)+"/token", g.basicClient, map[string]string{"access_token": tok}, nil)
	return err
}

// userStatus replays GET /user with tok and returns only the status.
func (g *gitHub) userStatus(ctx context.Context, tok string) int {
	st, err := g.call(ctx, http.MethodGet, g.api+"/user", bearer(tok), nil, nil)
	if st == 0 && err != nil {
		return 0
	}
	return st
}

// userLogin returns the login of a user token.
func (g *gitHub) userLogin(ctx context.Context, tok string) (string, error) {
	var u struct {
		Login string `json:"login"`
	}
	if _, err := g.call(ctx, http.MethodGet, g.api+"/user", bearer(tok), nil, &u); err != nil {
		return "", err
	}
	return u.Login, nil
}

// userTokens is the result of the OAuth code exchange or a refresh.
type userTokens struct {
	AccessToken           string    `json:"access_token"`
	RefreshToken          string    `json:"refresh_token"`
	ExpiresIn             int64     `json:"expires_in"`
	RefreshTokenExpiresIn int64     `json:"refresh_token_expires_in"`
	Error                 string    `json:"error"`
	ErrorDescription      string    `json:"error_description"`
	ObtainedAt            time.Time `json:"obtained_at"`
}

func (u userTokens) parent() minted {
	exp := time.Time{}
	if u.ExpiresIn > 0 {
		exp = u.ObtainedAt.Add(time.Duration(u.ExpiresIn) * time.Second)
	}
	return minted{token: u.AccessToken, expiresAt: exp}
}

// oauthToken posts to the web flow's token endpoint with form values.
func (g *gitHub) oauthToken(ctx context.Context, form url.Values) (userTokens, error) {
	form.Set("client_id", g.clientID)
	form.Set("client_secret", g.clientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.web+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return userTokens{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ghp-rigsandbox")
	resp, err := g.hc.Do(req)
	if err != nil {
		return userTokens{}, fmt.Errorf("POST /login/oauth/access_token: %w", errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	var ut userTokens
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ut); err != nil {
		return userTokens{}, fmt.Errorf("POST /login/oauth/access_token: status %d: decode: %w", resp.StatusCode, err)
	}
	if ut.Error != "" || ut.AccessToken == "" {
		return userTokens{}, fmt.Errorf("POST /login/oauth/access_token: status %d: %s %s", resp.StatusCode, ut.Error, ut.ErrorDescription)
	}
	ut.ObtainedAt = g.now()
	return ut, nil
}

// authorizeURL is the browser URL for the one-time user authorisation.
func (g *gitHub) authorizeURL(redirect, state string) string {
	return g.web + "/login/oauth/authorize?" + url.Values{
		"client_id":    {g.clientID},
		"redirect_uri": {redirect},
		"state":        {state},
	}.Encode()
}
