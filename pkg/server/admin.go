package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gorilla/mux"
	"go.uber.org/zap"
)

const (
	adminCookieName     = "urlx_admin"
	adminLoginAttempts  = 10
	adminLoginWindow    = 15 * time.Minute
	adminMaxGrace       = 7 * 24 * time.Hour
	adminMaxAllowedIPs  = 100
	adminBodyLimit      = 64 << 10
	adminRecentLinks    = 50
	adminAuditPageLimit = 100
)

type adminUserKey struct{}

// registerAdmin adds the admin panel page and its JSON API. Clients outside
// AdminAllowedIPs get a 404 for all of it.
func (y *Server) registerAdmin(mx *mux.Router) {
	y.adminLogins = newWindowLimiter(adminLoginWindow)

	page := y.adminIPOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(y.AssetPath, "index.html"))
	})
	mx.Handle("/admin", page).Methods(http.MethodGet)
	mx.Handle("/admin/", page).Methods(http.MethodGet)

	handle := func(method, path string, h http.HandlerFunc) {
		mx.Handle("/admin/api"+path, y.adminIPOnly(y.requireAdmin(h))).Methods(method)
	}
	mx.Handle("/admin/api/login", y.adminIPOnly(y.adminLogin)).Methods(http.MethodPost)
	handle(http.MethodPost, "/logout", y.adminLogout)
	handle(http.MethodGet, "/session", y.adminSession)
	handle(http.MethodGet, "/accounts", y.adminListAccounts)
	handle(http.MethodPost, "/accounts", y.adminCreateAccount)
	handle(http.MethodGet, "/accounts/{id}", y.adminGetAccount)
	handle(http.MethodPut, "/accounts/{id}", y.adminUpdateAccount)
	handle(http.MethodPost, "/accounts/{id}/tokens", y.adminCreateToken)
	handle(http.MethodPut, "/tokens/{id}", y.adminUpdateToken)
	handle(http.MethodPost, "/tokens/{id}/revoke", y.adminRevokeToken)
	handle(http.MethodPost, "/tokens/{id}/rotate", y.adminRotateToken)
	handle(http.MethodGet, "/audit", y.adminAudit)
	handle(http.MethodGet, "/docs", y.apiDocs)
}

// adminIPOnly applies the admin IP allowlist and cross-origin protection.
func (y *Server) adminIPOnly(next http.HandlerFunc) http.Handler {
	// SameSite=Strict already keeps the cookie off cross-site requests; this
	// also rejects writes from sibling subdomains.
	guarded := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Same-origin only: drop the site-wide CORS grant.
		w.Header().Del("Access-Control-Allow-Origin")
		w.Header().Del("Access-Control-Allow-Credentials")
		w.Header().Set("Cache-Control", "no-store")
		if !ipAllowed(y.AdminAllowedIPs, y.getRealClientIP(r)) {
			http.NotFound(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

func (y *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, err := y.API.SessionUser(adminCookie(r))
		if err != nil {
			y.apiFailure(w, "check session", err)
			return
		}
		if user == "" {
			jsonError(w, http.StatusUnauthorized, "Sign in required")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), adminUserKey{}, user)))
	}
}

func adminCookie(r *http.Request) string {
	c, err := r.Cookie(adminCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (y *Server) setAdminCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: adminCookieName, Value: value, Path: "/admin", MaxAge: maxAge,
		HttpOnly: true, Secure: y.isSecure(r), SameSite: http.SameSiteStrictMode,
	})
}

func (y *Server) adminEntry(r *http.Request, action string) AuditEntry {
	user, _ := r.Context().Value(adminUserKey{}).(string)
	return AuditEntry{Actor: user, IP: y.getRealClientIP(r), Action: action}
}

// readAdminJSON decodes a small JSON body, rejecting unknown fields so a typo
// in a security setting is an error instead of being silently ignored.
func readAdminJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, adminBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		jsonError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

// loginKey groups an IPv6 client by its /64, the smallest block one client
// normally controls, so rotating addresses does not reset the throttle.
func loginKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr = addr.Unmap(); addr.Is6() {
		if p, err := addr.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

func (y *Server) adminLogin(w http.ResponseWriter, r *http.Request) {
	ip := y.getRealClientIP(r)
	key := loginKey(ip)
	// Count the attempt before checking it, so parallel guesses cannot slip
	// past the limit.
	if ok, retry := y.adminLogins.allow(key, adminLoginAttempts); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
		jsonError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readAdminJSON(w, r, &body) {
		return
	}
	session, err := y.API.Login(body.Username, body.Password, strings.ReplaceAll(body.Code, " ", ""))
	if errors.Is(err, errBadLogin) {
		// Never log an unknown username: people type passwords there.
		actor := "unknown"
		if y.API.adminExists(body.Username) {
			actor = body.Username
		}
		if err := y.API.WriteAudit(AuditEntry{Actor: actor, IP: ip, Action: "admin.login_failed"}); err != nil {
			y.Logger.Error("Failed to write admin audit entry", zap.Error(err))
		}
		jsonError(w, http.StatusUnauthorized, "Invalid username, password or code")
		return
	}
	if err != nil {
		y.apiFailure(w, "sign in", err)
		return
	}
	if err := y.API.WriteAudit(AuditEntry{Actor: body.Username, IP: ip, Action: "admin.login"}); err != nil {
		_ = y.API.Logout(session)
		y.apiFailure(w, "sign in", err)
		return
	}
	y.adminLogins.reset(key)
	y.setAdminCookie(w, r, session, int(adminSessionMaxAge.Seconds()))
	y.writeJSON(w, http.StatusOK, map[string]string{"username": body.Username, "client_ip": ip})
}

func (y *Server) adminLogout(w http.ResponseWriter, r *http.Request) {
	if err := y.API.Logout(adminCookie(r)); err != nil {
		y.apiFailure(w, "sign out", err)
		return
	}
	y.setAdminCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

// adminSession also reports the client IP as the server sees it, the quickest
// way to notice that trusted-proxies is misconfigured before relying on
// IP allowlists.
func (y *Server) adminSession(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(adminUserKey{}).(string)
	y.writeJSON(w, http.StatusOK, map[string]string{"username": user, "client_ip": y.getRealClientIP(r)})
}

// --- Accounts ---

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, unicode.IsControl) {
		return "", errors.New("name must be 1 to 64 characters")
	}
	return name, nil
}

func validPermissions(perms, ceiling []string) ([]string, error) {
	for _, p := range perms {
		if !slices.Contains(ceiling, p) {
			return nil, fmt.Errorf("permission %q is not available here", p)
		}
	}
	// Canonical order, without duplicates.
	perms = intersect(allPermissions, perms)
	if len(perms) == 0 {
		return nil, errors.New("select at least one permission")
	}
	return perms, nil
}

type accountInput struct {
	Name          string   `json:"name"`
	Permissions   []string `json:"permissions"`
	Disabled      bool     `json:"disabled"`
	MaxExpiration int32    `json:"max_expiration"`
	MaxBytes      int64    `json:"max_bytes"`
	ForceOneTime  bool     `json:"force_one_time"`
	MonthlyQuota  int64    `json:"monthly_quota"`
}

func (in accountInput) account() (a APIAccount, err error) {
	if a.Name, err = validName(in.Name); err != nil {
		return a, err
	}
	if a.Permissions, err = validPermissions(in.Permissions, allPermissions); err != nil {
		return a, err
	}
	if in.MaxExpiration < 0 || in.MaxBytes < 0 || in.MonthlyQuota < 0 {
		return a, errors.New("limits cannot be negative")
	}
	a.Disabled, a.ForceOneTime = in.Disabled, in.ForceOneTime
	a.MaxExpiration, a.MaxBytes, a.MonthlyQuota = in.MaxExpiration, in.MaxBytes, in.MonthlyQuota
	return a, nil
}

func (a APIAccount) auditDetail() string {
	parts := []string{"enabled", strings.Join(a.Permissions, " ")}
	if a.Disabled {
		parts[0] = "disabled"
	}
	if a.MonthlyQuota > 0 {
		parts = append(parts, fmt.Sprintf("%d links/month", a.MonthlyQuota))
	}
	if a.MaxExpiration > 0 {
		parts = append(parts, "max lifetime "+(time.Duration(a.MaxExpiration)*time.Second).String())
	}
	if a.MaxBytes > 0 {
		parts = append(parts, "max size "+FormatSize(a.MaxBytes))
	}
	if a.ForceOneTime {
		parts = append(parts, "one-time only")
	}
	return strings.Join(parts, "; ")
}

func (y *Server) adminListAccounts(w http.ResponseWriter, _ *http.Request) {
	accounts, err := y.API.Accounts("")
	if err != nil {
		y.apiFailure(w, "list accounts", err)
		return
	}
	y.writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (y *Server) adminCreateAccount(w http.ResponseWriter, r *http.Request) {
	var in accountInput
	if !readAdminJSON(w, r, &in) {
		return
	}
	a, err := in.account()
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry := y.adminEntry(r, "account.created")
	entry.Detail = a.auditDetail()
	id, err := y.API.CreateAccount(a, entry)
	if err != nil {
		y.apiFailure(w, "create account", err)
		return
	}
	y.writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (y *Server) adminGetAccount(w http.ResponseWriter, r *http.Request) {
	account, err := y.API.Account(mux.Vars(r)["id"])
	if err != nil {
		y.apiFailure(w, "load account", err)
		return
	}
	tokens, err := y.API.Tokens(account.ID)
	if err != nil {
		y.apiFailure(w, "load tokens", err)
		return
	}
	links, err := y.API.Links(account.ID, "", 0, adminRecentLinks)
	if err != nil {
		y.apiFailure(w, "load links", err)
		return
	}
	// Link IDs are capabilities: whoever has one can fetch, and so burn, a
	// one-time secret. Admins only get the fingerprint used in the logs.
	for i := range links {
		links[i].ID = redactSecretID(links[i].ID)
	}
	y.writeJSON(w, http.StatusOK, map[string]any{"account": account, "tokens": tokens, "links": links})
}

func (y *Server) adminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	var in accountInput
	if !readAdminJSON(w, r, &in) {
		return
	}
	a, err := in.account()
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.ID = mux.Vars(r)["id"]
	entry := y.adminEntry(r, "account.updated")
	entry.Detail = a.auditDetail()
	if err := y.API.UpdateAccount(a, entry); err != nil {
		y.apiFailure(w, "update account", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Tokens ---

type tokenInput struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	AllowedIPs  []string `json:"allowed_ips"`
	RateLimit   int      `json:"rate_limit"`
	ExpiresAt   int64    `json:"expires_at"`
}

func (in tokenInput) token(account APIAccount) (t AccountToken, err error) {
	t.AccountID = account.ID
	if t.Name, err = validName(in.Name); err != nil {
		return t, err
	}
	if t.Permissions, err = validPermissions(in.Permissions, account.Permissions); err != nil {
		return t, err
	}
	if len(in.AllowedIPs) > adminMaxAllowedIPs {
		return t, fmt.Errorf("at most %d IP entries are allowed", adminMaxAllowedIPs)
	}
	if t.AllowedIPs, err = ParseIPAllowlist(in.AllowedIPs); err != nil {
		return t, err
	}
	if in.RateLimit < 0 {
		return t, errors.New("rate limit cannot be negative")
	}
	if in.ExpiresAt != 0 && in.ExpiresAt <= time.Now().Unix() {
		return t, errors.New("expiry must be in the future")
	}
	t.RateLimit, t.ExpiresAt = in.RateLimit, in.ExpiresAt
	return t, nil
}

func (t AccountToken) auditDetail() string {
	ips, rate, expiry := "any IP", "no rate limit", "never expires"
	if t.RateLimit > 0 {
		rate = fmt.Sprintf("%d requests/min", t.RateLimit)
	}
	if len(t.AllowedIPs) > 0 {
		ips = "IPs " + strings.Join(t.AllowedIPs, " ")
	}
	if t.ExpiresAt != 0 {
		expiry = "expires " + time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	return strings.Join([]string{strings.Join(t.Permissions, " "), ips, rate, expiry}, "; ")
}

func (y *Server) adminCreateToken(w http.ResponseWriter, r *http.Request) {
	account, err := y.API.Account(mux.Vars(r)["id"])
	if err != nil {
		y.apiFailure(w, "load account", err)
		return
	}
	var in tokenInput
	if !readAdminJSON(w, r, &in) {
		return
	}
	t, err := in.token(account)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	entry := y.adminEntry(r, "token.created")
	entry.Detail = account.Name + ": " + t.auditDetail()
	secret, err := y.API.CreateToken(t, entry)
	if err != nil {
		y.apiFailure(w, "create token", err)
		return
	}
	y.writeJSON(w, http.StatusCreated, map[string]string{"token": secret})
}

func (y *Server) adminUpdateToken(w http.ResponseWriter, r *http.Request) {
	old, err := y.API.Token(mux.Vars(r)["id"])
	if err != nil {
		y.apiFailure(w, "load token", err)
		return
	}
	account, err := y.API.Account(old.AccountID)
	if err != nil {
		y.apiFailure(w, "load account", err)
		return
	}
	var in tokenInput
	if !readAdminJSON(w, r, &in) {
		return
	}
	t, err := in.token(account)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	t.ID, t.Prefix = old.ID, old.Prefix
	entry := y.adminEntry(r, "token.updated")
	entry.Detail = account.Name + ": " + t.auditDetail()
	if err := y.API.UpdateToken(t, entry); err != nil {
		y.apiFailure(w, "update token", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (y *Server) adminRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := y.API.RevokeToken(mux.Vars(r)["id"], y.adminEntry(r, "token.revoked")); err != nil {
		y.apiFailure(w, "revoke token", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (y *Server) adminRotateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GraceHours int `json:"grace_hours"`
	}
	if !readAdminJSON(w, r, &in) {
		return
	}
	if in.GraceHours < 0 || in.GraceHours > int(adminMaxGrace.Hours()) {
		jsonError(w, http.StatusBadRequest, "Grace period must be between 0 and 168 hours")
		return
	}
	secret, err := y.API.RotateToken(mux.Vars(r)["id"], time.Duration(in.GraceHours)*time.Hour, y.adminEntry(r, "token.rotated"))
	if err != nil {
		y.apiFailure(w, "rotate token", err)
		return
	}
	y.writeJSON(w, http.StatusCreated, map[string]string{"token": secret})
}

func (y *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	before, ok := queryInt(r.URL.Query().Get("before"), 0)
	if !ok {
		jsonError(w, http.StatusBadRequest, "Invalid cursor")
		return
	}
	entries, err := y.API.AuditLog(before, adminAuditPageLimit)
	if err != nil {
		y.apiFailure(w, "load audit log", err)
		return
	}
	y.writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "more": len(entries) == adminAuditPageLimit})
}
