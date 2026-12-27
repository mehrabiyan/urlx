package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/mehrabiyan/urlx/pkg/urlx"
	"go.uber.org/zap"
)

// apiCaller is the authenticated account and token behind an /api/v1 request.
type apiCaller struct {
	account APIAccount
	token   AccountToken
}

type apiCallerKey struct{}

// apiCallerFrom returns the API caller of ctx, or nil for the public site.
func apiCallerFrom(ctx context.Context) *apiCaller {
	c, _ := ctx.Value(apiCallerKey{}).(*apiCaller)
	return c
}

// registerAPI adds the account-scoped REST API.
func (y *Server) registerAPI(mx *mux.Router) {
	y.apiRate = newWindowLimiter(time.Minute)
	if !y.ReadOnly {
		mx.Handle("/api/v1/secrets", y.requireAPIToken(PermSecretsCreate, y.createSecret)).Methods(http.MethodPost)
		if !y.DisableUpload {
			mx.Handle("/api/v1/files", y.requireAPIToken(PermFilesCreate, y.streamUpload)).Methods(http.MethodPost)
		}
	}
	mx.Handle("/api/v1/me", y.requireAPIToken("", y.apiMe)).Methods(http.MethodGet)
	mx.Handle("/api/v1/docs", y.requireAPIToken("", y.apiDocs)).Methods(http.MethodGet)
	mx.Handle("/api/v1/links", y.requireAPIToken(PermLinksList, y.apiListLinks)).Methods(http.MethodGet)
	mx.Handle("/api/v1/links/"+keyParameter, y.requireAPIToken(PermLinksRead, y.apiGetLink)).Methods(http.MethodGet)
	mx.Handle("/api/v1/links/"+keyParameter, y.requireAPIToken(PermLinksRevoke, y.apiRevokeLink)).Methods(http.MethodDelete)
}

// requireAPIToken authenticates the bearer token and enforces its IP
// allowlist, rate limit and permission before calling next. perm "" admits
// any valid token.
func (y *Server) requireAPIToken(perm string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, account, err := y.API.Authenticate(bearerToken(r))
		if errors.Is(err, errAPINotFound) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			jsonError(w, http.StatusUnauthorized, "Invalid or expired API token")
			return
		}
		if err != nil {
			y.Logger.Error("API token lookup failed", zap.Error(err))
			jsonError(w, http.StatusServiceUnavailable, "API temporarily unavailable")
			return
		}

		ip := y.getRealClientIP(r)
		// Checked before the rate limit: a stolen token used from elsewhere
		// must not be able to exhaust the owner's allowance.
		if !ipAllowed(token.AllowedIPs, ip) {
			// One audit entry per token and minute, so retries cannot flood the log.
			if ok, _ := y.apiRate.allow("denied:"+token.ID, 1); ok {
				if err := y.API.WriteAudit(AuditEntry{
					Actor: "api:" + account.Name, IP: ip, Action: "token.ip_denied",
					Target: token.Name + " (" + token.Prefix + "…)",
				}); err != nil {
					y.Logger.Error("Failed to write admin audit entry", zap.Error(err))
				}
			}
			jsonError(w, http.StatusForbidden, "IP address not allowed for this token")
			return
		}
		if token.RateLimit > 0 {
			if ok, retry := y.apiRate.allow("token:"+token.ID, token.RateLimit); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
				jsonError(w, http.StatusTooManyRequests, "Rate limit exceeded")
				return
			}
		}
		if err := y.API.TouchToken(token, ip); err != nil {
			y.Logger.Error("Failed to record API token use", zap.Error(err))
		}
		if perm != "" && !slices.Contains(token.Permissions, perm) {
			jsonError(w, http.StatusForbidden, "Token lacks permission "+perm)
			return
		}

		ctx := context.WithValue(r.Context(), apiCallerKey{}, &apiCaller{account: account, token: token})
		// Attribute the server's own audit log entries to the account.
		ctx = withSession(ctx, &sessionData{
			Sub:   "api-account:" + account.ID,
			Email: "service:" + account.Name,
			Name:  account.Name,
		})
		next(w, r.WithContext(ctx))
	})
}

// checkAccountPolicy applies the calling account's own limits on top of the
// server policy. Public requests have no caller and always pass.
func checkAccountPolicy(w http.ResponseWriter, caller *apiCaller, p creationPolicy, audit *auditor) bool {
	if caller == nil {
		return true
	}
	if limit := caller.account.MaxExpiration; limit > 0 && p.expiration > limit {
		audit.denied("expiration exceeds account limit")
		jsonError(w, http.StatusBadRequest, "Expiration exceeds this account's limit of "+strconv.Itoa(int(limit))+" seconds")
		return false
	}
	if caller.account.ForceOneTime && !p.oneTime {
		audit.denied("one-time required by account policy")
		jsonError(w, http.StatusBadRequest, "This account may only create one-time links")
		return false
	}
	return true
}

// accountMaxBytes lowers a server size limit to the calling account's limit.
// A server limit of 0 means unlimited.
func accountMaxBytes(caller *apiCaller, serverLimit int64) int64 {
	if caller == nil || caller.account.MaxBytes == 0 {
		return serverLimit
	}
	if serverLimit == 0 {
		return caller.account.MaxBytes
	}
	return min(serverLimit, caller.account.MaxBytes)
}

// reserveLink records ownership of a link about to be stored. The returned
// commit must be called once the content is stored; release undoes the
// reservation unless commit ran. Both are no-ops for public requests. When ok
// is false the error response has been written.
func (y *Server) reserveLink(w http.ResponseWriter, caller *apiCaller, key, kind string, oneTime bool, expiration int32, audit *auditor) (commit, release func(), ok bool) {
	noop := func() {}
	if caller == nil {
		return noop, noop, true
	}
	now := time.Now().Unix()
	err := y.API.ReserveLink(caller.token, caller.account.MonthlyQuota, APILink{
		ID: key, Kind: kind, OneTime: oneTime, CreatedAt: now, ExpiresAt: now + int64(expiration),
	})
	if errors.Is(err, errQuotaExceeded) {
		audit.denied("monthly quota exceeded")
		jsonError(w, http.StatusTooManyRequests, "Monthly link quota exceeded")
		return noop, noop, false
	}
	if err != nil {
		y.Logger.Error("Failed to record API link", zap.Error(err))
		audit.failure("failed to record link")
		jsonError(w, http.StatusInternalServerError, "Failed to record link")
		return noop, noop, false
	}
	committed := false
	return func() { committed = true }, func() {
		if committed {
			return
		}
		if err := y.API.ReleaseLink(key); err != nil {
			y.Logger.Error("Failed to release API link", zap.Error(err))
		}
	}, true
}

// writeCreated answers a successful creation: the original response for the
// public site, a link description for API callers.
func (y *Server) writeCreated(w http.ResponseWriter, r *http.Request, key, kind string, public map[string]string) {
	caller := apiCallerFrom(r.Context())
	if caller == nil {
		y.writeJSON(w, http.StatusOK, public)
		return
	}
	link, err := y.API.Link(caller.account.ID, key)
	if err != nil {
		// The link exists and works; failing here would only make the client
		// create it twice.
		y.Logger.Error("Failed to load created API link", zap.Error(err))
		link = APILink{ID: key, TokenID: caller.token.ID, Kind: kind, Status: LinkActive}
	}
	y.writeJSON(w, http.StatusCreated, struct {
		apiLinkBody
		ReceiptToken string `json:"receipt_token,omitempty"`
	}{y.linkBody(r, link), public["receipt_token"]})
}

type apiLinkBody struct {
	APILink
	// URL opens the link and asks for the decryption key. Append "/<key>" for
	// a one-click link; the server never knows the key.
	URL string `json:"url"`
}

func (y *Server) linkBody(r *http.Request, l APILink) apiLinkBody {
	return apiLinkBody{l, urlx.SecretURL(y.linkOrigin(r), l.ID, "", l.Kind == WebhookKindFile, true)}
}

// requestOrigin is the address the client used to reach this server.
func (y *Server) requestOrigin(r *http.Request) string {
	if y.isSecure(r) {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

// linkOrigin is the address links point to: --public-url when set.
func (y *Server) linkOrigin(r *http.Request) string {
	if y.PublicURL != "" {
		return strings.TrimSuffix(y.PublicURL, "/")
	}
	return y.requestOrigin(r)
}

// linkViewed and linkRevoked keep API link metadata in step with the public
// endpoints. Best effort: they never fail delivery of a secret.
func (y *Server) linkViewed(key string)  { y.markLink(key, (*APIStore).MarkLinkViewed) }
func (y *Server) linkRevoked(key string) { y.markLink(key, (*APIStore).MarkLinkRevoked) }

func (y *Server) markLink(key string, mark func(*APIStore, string) error) {
	if y.API == nil {
		return
	}
	if err := mark(y.API, key); err != nil {
		y.Logger.Error("Failed to update API link", zap.Error(err))
	}
}

// apiMe describes the calling token: what it may do and what is left.
func (y *Server) apiMe(w http.ResponseWriter, r *http.Request) {
	caller := apiCallerFrom(r.Context())
	account, err := y.API.Account(caller.account.ID)
	if err != nil {
		y.apiFailure(w, "load account", err)
		return
	}
	y.writeJSON(w, http.StatusOK, map[string]any{
		"account":         account.Name,
		"token":           caller.token.Name,
		"permissions":     caller.token.Permissions,
		"expires_at":      caller.token.ExpiresAt,
		"rate_limit":      caller.token.RateLimit,
		"max_expiration":  account.MaxExpiration,
		"max_bytes":       account.MaxBytes,
		"force_one_time":  account.ForceOneTime,
		"monthly_quota":   account.MonthlyQuota,
		"used_this_month": account.UsedThisMonth,
	})
}

func (y *Server) apiListLinks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := q.Get("status")
	if status != "" && !slices.Contains([]string{LinkActive, LinkViewed, LinkExpired, LinkRevoked}, status) {
		jsonError(w, http.StatusBadRequest, "status must be active, viewed, expired or revoked")
		return
	}
	limit, ok := queryInt(q.Get("limit"), 50)
	if !ok || limit < 1 || limit > 200 {
		jsonError(w, http.StatusBadRequest, "limit must be between 1 and 200")
		return
	}
	cursor, ok := queryInt(q.Get("cursor"), 0)
	if !ok {
		jsonError(w, http.StatusBadRequest, "Invalid cursor")
		return
	}
	// One extra row tells whether another page exists.
	links, err := y.API.Links(apiCallerFrom(r.Context()).account.ID, status, cursor, int(limit)+1)
	if err != nil {
		y.apiFailure(w, "list links", err)
		return
	}
	response := map[string]any{}
	if len(links) > int(limit) {
		links = links[:limit]
		response["next_cursor"] = strconv.FormatInt(links[limit-1].Seq, 10)
	}
	bodies := make([]apiLinkBody, len(links))
	for i, l := range links {
		bodies[i] = y.linkBody(r, l)
	}
	response["links"] = bodies
	y.writeJSON(w, http.StatusOK, response)
}

func queryInt(raw string, fallback int64) (int64, bool) {
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return n, err == nil && n >= 0
}

func (y *Server) apiGetLink(w http.ResponseWriter, r *http.Request) {
	link, err := y.API.Link(apiCallerFrom(r.Context()).account.ID, mux.Vars(r)["key"])
	if err != nil {
		y.apiFailure(w, "load link", err)
		return
	}
	y.writeJSON(w, http.StatusOK, y.linkBody(r, link))
}

// apiRevokeLink deletes a link of the calling account before it ends.
func (y *Server) apiRevokeLink(w http.ResponseWriter, r *http.Request) {
	key := mux.Vars(r)["key"]
	session, _ := y.getSession(r)
	audit := y.newAuditor("link.revoked", y.getRealClientIP(r), session)
	audit.setSecretID(key)

	link, err := y.API.Link(apiCallerFrom(r.Context()).account.ID, key)
	if err != nil {
		audit.failure("not found")
		y.apiFailure(w, "load link", err)
		return
	}
	if link.Status != LinkActive {
		audit.failure("already " + link.Status)
		jsonError(w, http.StatusConflict, "Link is already "+link.Status)
		return
	}
	isFile := link.Kind == WebhookKindFile
	dbKey := key
	if isFile {
		dbKey = streamKeyPrefix + key
	}
	deleted, err := y.DB.Delete(dbKey)
	if err != nil {
		audit.failure("database error")
		y.apiFailure(w, "revoke link", err)
		return
	}
	if !deleted {
		// Opened between the two reads, or dropped by the storage backend.
		audit.failure("already gone")
		jsonError(w, http.StatusConflict, "Link is no longer available")
		return
	}
	// The metadata is gone, so the link is dead from here on even if removing
	// the blob fails; store cleanup collects leftovers at expiry.
	if isFile && y.FileStore != nil {
		if err := y.FileStore.Delete(r.Context(), key); err != nil {
			y.Logger.Error("Failed to delete revoked file", zap.Error(err))
		}
	}
	y.linkRevoked(key)
	y.webhookDeleted(key)
	audit.success()
	w.WriteHeader(http.StatusNoContent)
}

// apiFailure maps a store error to a response, logging unexpected ones.
func (y *Server) apiFailure(w http.ResponseWriter, action string, err error) {
	switch {
	case errors.Is(err, errAPINotFound):
		jsonError(w, http.StatusNotFound, "Not found")
	case errors.Is(err, errNameTaken):
		jsonError(w, http.StatusConflict, "That name is already in use")
	case errors.Is(err, errTokenInactive):
		jsonError(w, http.StatusConflict, "Token is revoked or expired")
	default:
		y.Logger.Error("API request failed", zap.String("action", action), zap.Error(err))
		jsonError(w, http.StatusInternalServerError, "Failed to "+action)
	}
}
