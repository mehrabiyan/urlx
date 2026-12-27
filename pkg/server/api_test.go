package server

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/mehrabiyan/urlx/pkg/urlx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// apiEnv is a server with the API and admin panel enabled on a fresh store.
type apiEnv struct {
	t       *testing.T
	store   *APIStore
	db      *handlerDB
	handler http.Handler
}

func newAPIEnv(t *testing.T, configure func(*Server)) *apiEnv {
	t.Helper()
	store, err := OpenAPIStore(filepath.Join(t.TempDir(), "api db.sqlite")) // the space checks DSN escaping
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	db := newHandlerDB(urlx.Secret{}, false)
	y := newTestServer(t, db, 10000, false)
	y.API, y.AdminPanel, y.MaxFileSize = store, true, 1<<20
	if configure != nil {
		configure(&y)
	}
	return &apiEnv{t: t, store: store, db: db, handler: y.HTTPHandler()}
}

type reqOpt func(*http.Request)

func bearer(token string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}
func fromIP(ip string) reqOpt { return func(r *http.Request) { r.RemoteAddr = ip + ":4000" } }
func header(k, v string) reqOpt {
	return func(r *http.Request) { r.Header.Set(k, v) }
}
func cookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }

func (e *apiEnv) do(method, path string, body any, opts ...reqOpt) (*httptest.ResponseRecorder, map[string]any) {
	e.t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	default:
		data, err := json.Marshal(b)
		require.NoError(e.t, err)
		reader = bytes.NewReader(data)
	}
	r := httptest.NewRequest(method, path, reader)
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	var decoded map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &decoded)
	return w, decoded
}

func (e *apiEnv) account(a APIAccount) APIAccount {
	e.t.Helper()
	if a.Permissions == nil {
		a.Permissions = allPermissions
	}
	id, err := e.store.CreateAccount(a, AuditEntry{Action: "test"})
	require.NoError(e.t, err)
	a.ID = id
	return a
}

func (e *apiEnv) token(a APIAccount, tok AccountToken) string {
	e.t.Helper()
	tok.AccountID = a.ID
	if tok.Name == "" {
		tok.Name = "test"
	}
	if tok.Permissions == nil {
		tok.Permissions = allPermissions
	}
	secret, err := e.store.CreateToken(tok, AuditEntry{Action: "test"})
	require.NoError(e.t, err)
	return secret
}

func secretBody(oneTime bool, expiration int) map[string]any {
	return map[string]any{"message": contractPGPMessage, "expiration": expiration, "one_time": oneTime}
}

func (e *apiEnv) createLink(token string) string {
	e.t.Helper()
	w, body := e.do("POST", "/api/v1/secrets", secretBody(true, 3600), bearer(token))
	require.Equal(e.t, http.StatusCreated, w.Code, w.Body.String())
	return body["id"].(string)
}

func TestAPIAccountIsolation(t *testing.T) {
	e := newAPIEnv(t, nil)
	alice := e.token(e.account(APIAccount{Name: "alice"}), AccountToken{})
	bobAccount := e.account(APIAccount{Name: "bob"})
	bob, bob2 := e.token(bobAccount, AccountToken{}), e.token(bobAccount, AccountToken{})
	id := e.createLink(alice)

	// Bob cannot see, probe or revoke it: same answer as an unknown link.
	unknown, _ := e.do("GET", "/api/v1/links/0000000000000000000000", nil, bearer(bob))
	for _, method := range []string{"GET", "DELETE"} {
		w, _ := e.do(method, "/api/v1/links/"+id, nil, bearer(bob))
		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Equal(t, unknown.Body.String(), w.Body.String())
	}
	_, list := e.do("GET", "/api/v1/links", nil, bearer(bob))
	assert.Empty(t, list["links"])

	// Links created on the public site belong to nobody.
	w, public := e.do("POST", "/create/secret", secretBody(true, 3600))
	require.Equal(t, http.StatusOK, w.Code)
	w, _ = e.do("GET", "/api/v1/links/"+public["message"].(string), nil, bearer(alice))
	assert.Equal(t, http.StatusNotFound, w.Code)

	// The owner still has it, and tokens of one account share its links.
	w, link := e.do("GET", "/api/v1/links/"+id, nil, bearer(alice))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, LinkActive, link["status"])
	assert.NotContains(t, w.Body.String(), "PGP")
	w, _ = e.do("GET", "/api/v1/links/"+e.createLink(bob), nil, bearer(bob2))
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestAPILinkLifecycle(t *testing.T) {
	e := newAPIEnv(t, nil)
	token := e.token(e.account(APIAccount{Name: "a"}), AccountToken{})
	status := func(id string) any {
		_, body := e.do("GET", "/api/v1/links/"+id, nil, bearer(token))
		return body["status"]
	}

	viewed := e.createLink(token)
	w, _ := e.do("GET", "/secret/"+viewed, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, LinkViewed, status(viewed))
	w, _ = e.do("DELETE", "/api/v1/links/"+viewed, nil, bearer(token))
	assert.Equal(t, http.StatusConflict, w.Code)

	revoked := e.createLink(token)
	w, _ = e.do("DELETE", "/api/v1/links/"+revoked, nil, bearer(token))
	require.Equal(t, http.StatusNoContent, w.Code)
	assert.Equal(t, LinkRevoked, status(revoked))
	w, _ = e.do("GET", "/secret/"+revoked, nil)
	assert.Equal(t, http.StatusNotFound, w.Code, "revoked secret must be unreadable")

	// A file: binary body, SKESK packet tag first.
	w, file := e.do("POST", "/api/v1/files", append([]byte{0xc3}, make([]byte, 50)...), bearer(token),
		header("Content-Type", "application/octet-stream"), header("X-Urlx-Expiration", "3600"), header("X-Urlx-OneTime", "true"))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Contains(t, file["url"], "/#/f/"+file["id"].(string))
	w, _ = e.do("DELETE", "/api/v1/links/"+file["id"].(string), nil, bearer(token))
	require.Equal(t, http.StatusNoContent, w.Code)
	w, _ = e.do("GET", "/file/"+file["id"].(string), nil)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// Paging walks every link exactly once, newest first.
	var seen []string
	for path := "/api/v1/links?limit=2"; path != ""; {
		_, page := e.do("GET", path, nil, bearer(token))
		for _, l := range page["links"].([]any) {
			seen = append(seen, l.(map[string]any)["id"].(string))
		}
		path = ""
		if next, ok := page["next_cursor"].(string); ok {
			path = "/api/v1/links?limit=2&cursor=" + next
		}
	}
	assert.Equal(t, []string{file["id"].(string), revoked, viewed}, seen)
	_, page := e.do("GET", "/api/v1/links?status=viewed", nil, bearer(token))
	assert.Len(t, page["links"], 1)
}

func TestAPITokenChecks(t *testing.T) {
	e := newAPIEnv(t, func(y *Server) { y.TrustedProxies = []string{"10.0.0.1"} })
	a := e.account(APIAccount{Name: "a"})
	code := func(token string, opts ...reqOpt) int {
		w, _ := e.do("GET", "/api/v1/me", nil, append([]reqOpt{bearer(token)}, opts...)...)
		return w.Code
	}

	assert.Equal(t, 401, code(""))
	assert.Equal(t, 401, code("urlx_nope"))
	assert.Equal(t, 401, code(e.token(a, AccountToken{ExpiresAt: time.Now().Unix() - 1})))

	limited := e.token(a, AccountToken{AllowedIPs: []string{"203.0.113.0/24", "2001:db8::/64"}})
	assert.Equal(t, 200, code(limited, fromIP("203.0.113.9")))
	assert.Equal(t, 200, code(limited, fromIP("[2001:db8::5]")))
	assert.Equal(t, 200, code(limited, fromIP("[::ffff:203.0.113.9]")))
	assert.Equal(t, 403, code(limited, fromIP("198.51.100.1")))
	// X-Forwarded-For counts only when a trusted proxy sent it.
	xff := header("X-Forwarded-For", "203.0.113.9")
	assert.Equal(t, 200, code(limited, fromIP("10.0.0.1"), xff))
	assert.Equal(t, 403, code(limited, fromIP("198.51.100.1"), xff))
	assert.Equal(t, 403, code(limited, fromIP("10.0.0.1"), header("X-Forwarded-For", "203.0.113.9, 198.51.100.1")))

	rated := e.token(a, AccountToken{RateLimit: 2, AllowedIPs: []string{"203.0.113.9/32"}})
	for range 5 {
		assert.Equal(t, 403, code(rated, fromIP("198.51.100.1")), "denied IPs must not use up the allowance")
	}
	assert.Equal(t, 200, code(rated, fromIP("203.0.113.9")))
	assert.Equal(t, 200, code(rated, fromIP("203.0.113.9")))
	assert.Equal(t, 429, code(rated, fromIP("203.0.113.9")))

	// Narrowing or disabling the account affects existing tokens at once.
	full := e.token(a, AccountToken{})
	a.Permissions = []string{PermLinksList}
	require.NoError(t, e.store.UpdateAccount(a, AuditEntry{}))
	w, _ := e.do("POST", "/api/v1/secrets", secretBody(true, 3600), bearer(full))
	assert.Equal(t, 403, w.Code)
	a.Disabled = true
	require.NoError(t, e.store.UpdateAccount(a, AuditEntry{}))
	assert.Equal(t, 401, code(full))
}

func TestAPITokenPermissions(t *testing.T) {
	e := newAPIEnv(t, nil)
	a := e.account(APIAccount{Name: "a"})
	id := e.createLink(e.token(a, AccountToken{}))
	calls := map[string][2]string{
		PermSecretsCreate: {"POST", "/api/v1/secrets"},
		PermFilesCreate:   {"POST", "/api/v1/files"},
		PermLinksList:     {"GET", "/api/v1/links"},
		PermLinksRead:     {"GET", "/api/v1/links/" + id},
		PermLinksRevoke:   {"DELETE", "/api/v1/links/" + id},
	}
	for _, granted := range allPermissions {
		token := e.token(a, AccountToken{Permissions: []string{granted}})
		for needed, call := range calls {
			if needed == granted {
				continue
			}
			w, _ := e.do(call[0], call[1], nil, bearer(token))
			assert.Equal(t, 403, w.Code, "%s with only %s", needed, granted)
		}
	}
}

func TestAPIAccountLimits(t *testing.T) {
	e := newAPIEnv(t, nil)
	strict := e.token(e.account(APIAccount{Name: "strict", ForceOneTime: true, MaxExpiration: 3600, MaxBytes: 20}), AccountToken{})
	for name, body := range map[string]map[string]any{
		"multi-view": secretBody(false, 3600), "too long lived": secretBody(true, 86400), "too large": secretBody(true, 3600),
	} {
		w, _ := e.do("POST", "/api/v1/secrets", body, bearer(strict))
		assert.Equal(t, 400, w.Code, name)
	}
	w, _ := e.do("POST", "/api/v1/files", append([]byte{0xc3}, make([]byte, 50)...), bearer(strict),
		header("Content-Type", "application/octet-stream"), header("X-Urlx-Expiration", "3600"), header("X-Urlx-OneTime", "true"))
	assert.Equal(t, 413, w.Code)

	// Concurrent creations cannot overshoot the quota.
	capped := e.token(e.account(APIAccount{Name: "capped", MonthlyQuota: 3}), AccountToken{})
	var created atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if w, _ := e.do("POST", "/api/v1/secrets", secretBody(true, 3600), bearer(capped)); w.Code == 201 {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	assert.EqualValues(t, 3, created.Load())

	// A failed store gives the reservation back.
	flaky := e.account(APIAccount{Name: "flaky", MonthlyQuota: 1})
	token := e.token(flaky, AccountToken{})
	e.db.writeErr = assert.AnError
	w, _ = e.do("POST", "/api/v1/secrets", secretBody(true, 3600), bearer(token))
	assert.Equal(t, 500, w.Code)
	e.db.writeErr = nil
	e.createLink(token)
}

func TestAPITokenRotation(t *testing.T) {
	e := newAPIEnv(t, nil)
	a := e.account(APIAccount{Name: "a"})
	old := e.token(a, AccountToken{AllowedIPs: []string{"192.0.2.0/24"}, Permissions: []string{PermLinksList}})
	tokens, err := e.store.Tokens(a.ID)
	require.NoError(t, err)
	next, err := e.store.RotateToken(tokens[0].ID, time.Hour, AuditEntry{})
	require.NoError(t, err)

	oldToken, _, err := e.store.Authenticate(old)
	require.NoError(t, err, "old token works during the grace period")
	assert.InDelta(t, time.Now().Unix()+3600, oldToken.ExpiresAt, 2)
	nextToken, _, err := e.store.Authenticate(next)
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.0/24"}, nextToken.AllowedIPs)
	assert.Equal(t, []string{PermLinksList}, nextToken.Permissions)

	last, err := e.store.RotateToken(nextToken.ID, 0, AuditEntry{})
	require.NoError(t, err)
	_, _, err = e.store.Authenticate(next)
	require.ErrorIs(t, err, errAPINotFound, "zero grace ends the old token at once")
	_, err = e.store.RotateToken(nextToken.ID, 0, AuditEntry{})
	require.ErrorIs(t, err, errTokenInactive)

	lastToken, _, err := e.store.Authenticate(last)
	require.NoError(t, err)
	require.NoError(t, e.store.RevokeToken(lastToken.ID, AuditEntry{}))
	_, _, err = e.store.Authenticate(last)
	require.ErrorIs(t, err, errAPINotFound)
}

func TestTOTPVectors(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, truncated to 6 digits.
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		assert.Equal(t, want, totpCode(key, at/totpPeriod))
	}
}

func (e *apiEnv) login(c AdminCredentials, step int64, opts ...reqOpt) (*httptest.ResponseRecorder, *http.Cookie) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(c.TOTPSecret)
	require.NoError(e.t, err)
	w, _ := e.do("POST", "/admin/api/login", map[string]string{
		"username": c.Username, "password": c.Password, "code": totpCode(key, time.Now().Unix()/totpPeriod+step),
	}, opts...)
	if cookies := w.Result().Cookies(); len(cookies) > 0 {
		return w, cookies[0]
	}
	return w, nil
}

func TestAdminLogin(t *testing.T) {
	e := newAPIEnv(t, nil)
	creds, err := e.store.ResetAdmin("root")
	require.NoError(t, err)

	w, session := e.login(creds, 0)
	require.Equal(t, 200, w.Code, w.Body.String())
	assert.True(t, session.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)
	assert.Equal(t, "/admin", session.Path)
	assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))

	w, _ = e.do("GET", "/admin/api/session", nil, cookie(session))
	assert.Equal(t, 200, w.Code)
	w, _ = e.login(creds, 0)
	assert.Equal(t, 401, w.Code, "a code works once")
	bad := creds
	bad.Password = "wrong"
	w, _ = e.login(bad, 1)
	assert.Equal(t, 401, w.Code)
	bad = creds
	bad.Username = "nobody"
	w, _ = e.login(bad, 1)
	assert.Equal(t, 401, w.Code)

	// Cross-origin writes are refused even with a valid cookie.
	w, _ = e.do("POST", "/admin/api/logout", nil, cookie(session), header("Sec-Fetch-Site", "same-site"))
	assert.Equal(t, 403, w.Code)

	// Resetting credentials signs the admin out.
	creds, err = e.store.ResetAdmin("root")
	require.NoError(t, err)
	w, _ = e.do("GET", "/admin/api/session", nil, cookie(session))
	assert.Equal(t, 401, w.Code)
	w, session = e.login(creds, 0)
	require.Equal(t, 200, w.Code)
	w, _ = e.do("POST", "/admin/api/logout", nil, cookie(session))
	assert.Equal(t, 204, w.Code)
	w, _ = e.do("GET", "/admin/api/session", nil, cookie(session))
	assert.Equal(t, 401, w.Code)

	// Idle sessions end.
	w, session = e.login(creds, 1)
	require.Equal(t, 200, w.Code)
	_, err = e.store.db.Exec(`UPDATE admin_sessions SET seen_at = seen_at - ?`, int64(adminSessionIdle.Seconds())+1)
	require.NoError(t, err)
	w, _ = e.do("GET", "/admin/api/session", nil, cookie(session))
	assert.Equal(t, 401, w.Code)

	// Guessing is throttled per client, and correct credentials do not bypass it.
	for range adminLoginAttempts {
		e.login(bad, 0, fromIP("198.51.100.7"))
	}
	w, _ = e.login(creds, 1, fromIP("198.51.100.7"))
	assert.Equal(t, 429, w.Code)
}

func TestAdminAccess(t *testing.T) {
	e := newAPIEnv(t, func(y *Server) { y.AdminAllowedIPs = []string{"192.0.2.0/24"} })
	routes := [][2]string{
		{"GET", "/accounts"}, {"POST", "/accounts"}, {"GET", "/accounts/x"}, {"PUT", "/accounts/x"},
		{"POST", "/accounts/x/tokens"}, {"PUT", "/tokens/x"}, {"POST", "/tokens/x/revoke"},
		{"POST", "/tokens/x/rotate"}, {"GET", "/audit"}, {"GET", "/docs"}, {"GET", "/session"}, {"POST", "/logout"},
	}
	apiToken := e.token(e.account(APIAccount{Name: "a"}), AccountToken{})
	for _, r := range routes {
		w, _ := e.do(r[0], "/admin/api"+r[1], nil, bearer(apiToken))
		assert.Equal(t, 401, w.Code, "%v without a session", r)
		w, _ = e.do(r[0], "/admin/api"+r[1], nil, fromIP("198.51.100.1"))
		assert.Equal(t, 404, w.Code, "%v from outside the allowlist", r)
	}
	w, _ := e.do("GET", "/admin", nil, fromIP("198.51.100.1"))
	assert.Equal(t, 404, w.Code)
}

func TestAdminManagesTokens(t *testing.T) {
	e := newAPIEnv(t, nil)
	creds, err := e.store.ResetAdmin("root")
	require.NoError(t, err)
	_, c := e.login(creds, 0)
	session := cookie(c)

	account := map[string]any{"name": "acme", "permissions": []string{PermSecretsCreate, PermLinksList}}
	w, body := e.do("POST", "/admin/api/accounts", account, session)
	require.Equal(t, 201, w.Code, w.Body.String())
	path := "/admin/api/accounts/" + body["id"].(string)
	account["name"] = "ACME"
	w, _ = e.do("POST", "/admin/api/accounts", account, session)
	assert.Equal(t, 409, w.Code)

	for name, bad := range map[string]map[string]any{
		"permission above account": {"name": "t", "permissions": []string{PermLinksRevoke}},
		"no permission":            {"name": "t"},
		"bad ip":                   {"name": "t", "permissions": []string{PermLinksList}, "allowed_ips": []string{"300.1.1.1"}},
		"past expiry":              {"name": "t", "permissions": []string{PermLinksList}, "expires_at": 1},
		"misspelt restriction":     {"name": "t", "permissions": []string{PermLinksList}, "allowed_ip": []string{"192.0.2.1"}},
	} {
		w, _ := e.do("POST", path+"/tokens", bad, session)
		assert.Equal(t, 400, w.Code, name)
	}
	w, body = e.do("POST", path+"/tokens", map[string]any{
		"name": "ci", "permissions": []string{PermSecretsCreate}, "allowed_ips": []string{"192.0.2.1"}}, session)
	require.Equal(t, 201, w.Code, w.Body.String())
	secret := body["token"].(string)
	id := e.createLink(secret)

	// Neither the credential nor the link ID can be read back.
	w, body = e.do("GET", path, nil, session)
	require.Equal(t, 200, w.Code)
	assert.NotContains(t, w.Body.String(), secret)
	assert.NotContains(t, w.Body.String(), hashToken(secret))
	assert.NotContains(t, w.Body.String(), id)
	token := body["tokens"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{"192.0.2.1/32"}, token["allowed_ips"])

	w, _ = e.do("POST", "/admin/api/tokens/"+token["id"].(string)+"/revoke", nil, session)
	require.Equal(t, 204, w.Code)
	w, _ = e.do("GET", "/api/v1/me", nil, bearer(secret))
	assert.Equal(t, 401, w.Code)

	w, _ = e.do("GET", "/admin/api/audit", nil, session)
	for _, action := range []string{"admin.login", "account.created", "token.created", "token.revoked"} {
		assert.Contains(t, w.Body.String(), action)
	}
	assert.NotContains(t, w.Body.String(), secret)
}

func TestAPIRetention(t *testing.T) {
	e := newAPIEnv(t, nil)
	a := e.account(APIAccount{Name: "a"})
	token := e.token(a, AccountToken{})
	old, live := e.createLink(token), e.createLink(token)
	_, err := e.store.db.Exec(`UPDATE links SET created_at=1, expires_at=2 WHERE id=?`, old)
	require.NoError(t, err)
	require.NoError(t, e.store.Purge(90*24*time.Hour))
	_, err = e.store.Link(a.ID, old)
	require.ErrorIs(t, err, errAPINotFound)
	_, err = e.store.Link(a.ID, live)
	require.NoError(t, err)
}

func TestParseIPAllowlist(t *testing.T) {
	got, err := ParseIPAllowlist([]string{" 192.0.2.7/24 ", "192.0.2.0/24", "", "::ffff:198.51.100.1", "2001:db8::1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.0/24", "198.51.100.1/32", "2001:db8::1/128"}, got)
	for _, bad := range []string{"example.com", "10.0.0.0/33", "fe80::1%eth0", "::ffff:10.0.0.0/104"} {
		_, err := ParseIPAllowlist([]string{bad})
		assert.Error(t, err, bad)
	}
}

func TestAPIDocs(t *testing.T) {
	get := func(configure func(*Server)) string {
		e := newAPIEnv(t, configure)
		w, _ := e.do("GET", "/api/v1/docs", nil)
		require.Equal(t, 401, w.Code)
		w, _ = e.do("GET", "/api/v1/docs", nil, bearer(e.token(e.account(APIAccount{Name: "a"}), AccountToken{})))
		require.Equal(t, 200, w.Code)
		assert.Equal(t, "text/markdown; charset=utf-8", w.Header().Get("Content-Type"))
		assert.NotContains(t, w.Body.String(), "{{")
		assert.NotContains(t, w.Body.String(), "<no value>")
		return w.Body.String()
	}

	// Every route and permission is documented.
	doc := get(nil)
	y := newTestServer(t, newMockDB(), 10000, false)
	mx := mux.NewRouter()
	y.registerAPI(mx)
	require.NoError(t, mx.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		require.NoError(t, err)
		methods, err := route.GetMethods()
		require.NoError(t, err)
		assert.Contains(t, doc, "`"+methods[0]+" "+strings.ReplaceAll(path, keyParameter, "{id}")+"`")
		return nil
	}))
	for _, p := range allPermissions {
		assert.Contains(t, doc, "`"+p+"`")
	}
	assert.Contains(t, doc, "http://example.com/api/v1/secrets")

	// The text follows the server's configuration.
	doc = get(func(y *Server) {
		y.DisableUpload, y.PublicURL, y.ForceExpiration = true, "https://read.example.org/", "1d"
	})
	assert.NotContains(t, doc, "/api/v1/files")
	assert.Contains(t, doc, "https://read.example.org/#/s/")
	assert.Contains(t, doc, "must be `86400`")
	assert.NotContains(t, doc, "expiration: 3600")
	assert.NotContains(t, get(func(y *Server) { y.ReadOnly = true }), "/api/v1/secrets")
}

func TestAPIDisabledByDefault(t *testing.T) {
	y := newTestServer(t, newMockDB(), 10000, false)
	h := y.HTTPHandler()
	for _, path := range []string{"/api/v1/me", "/admin", "/admin/api/session"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, strings.NewReader("")))
		assert.Equal(t, 404, w.Code, path)
	}
}
