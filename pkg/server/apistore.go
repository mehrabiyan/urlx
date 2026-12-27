package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mehrabiyan/urlx/pkg/urlx"
	"go.uber.org/zap"
	_ "modernc.org/sqlite" // pure-Go driver, so the distroless image needs no libc extras
)

// API permissions. An account's permissions are the ceiling for its tokens:
// a token can only use what both the token and the account allow.
const (
	PermSecretsCreate = "secrets:create"
	PermFilesCreate   = "files:create"
	PermLinksList     = "links:list"
	PermLinksRead     = "links:read"
	PermLinksRevoke   = "links:revoke"
)

var allPermissions = []string{PermSecretsCreate, PermFilesCreate, PermLinksList, PermLinksRead, PermLinksRevoke}

// Link states reported to API clients.
const (
	LinkActive  = "active"
	LinkViewed  = "viewed"
	LinkExpired = "expired"
	LinkRevoked = "revoked"
)

var (
	errAPINotFound   = errors.New("not found")
	errNameTaken     = errors.New("name already in use")
	errQuotaExceeded = errors.New("monthly quota exceeded")
	errTokenInactive = errors.New("token is revoked or expired")
)

const apiSchema = `
CREATE TABLE IF NOT EXISTS admins (
	username   TEXT PRIMARY KEY,
	pw_hash    BLOB NOT NULL,
	pw_salt    BLOB NOT NULL,
	totp_key   BLOB NOT NULL,
	totp_last  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin_sessions (
	hash       TEXT PRIMARY KEY,
	username   TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
	created_at INTEGER NOT NULL,
	seen_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
	id             TEXT PRIMARY KEY,
	name           TEXT NOT NULL UNIQUE COLLATE NOCASE,
	permissions    TEXT NOT NULL,
	disabled       INTEGER NOT NULL DEFAULT 0,
	max_expiration INTEGER NOT NULL DEFAULT 0,
	max_bytes      INTEGER NOT NULL DEFAULT 0,
	force_one_time INTEGER NOT NULL DEFAULT 0,
	monthly_quota  INTEGER NOT NULL DEFAULT 0,
	created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
	id           TEXT PRIMARY KEY,
	account_id   TEXT NOT NULL REFERENCES accounts(id),
	name         TEXT NOT NULL,
	hash         TEXT NOT NULL UNIQUE,
	prefix       TEXT NOT NULL,
	permissions  TEXT NOT NULL,
	allowed_ips  TEXT NOT NULL DEFAULT '',
	rate_limit   INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL DEFAULT 0,
	revoked_at   INTEGER NOT NULL DEFAULT 0,
	last_used_at INTEGER NOT NULL DEFAULT 0,
	last_used_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS tokens_account ON tokens(account_id);
CREATE TABLE IF NOT EXISTS links (
	seq        INTEGER PRIMARY KEY AUTOINCREMENT,
	id         TEXT NOT NULL UNIQUE,
	account_id TEXT NOT NULL REFERENCES accounts(id),
	token_id   TEXT NOT NULL REFERENCES tokens(id),
	kind       TEXT NOT NULL,
	one_time   INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	viewed_at  INTEGER NOT NULL DEFAULT 0,
	revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS links_account ON links(account_id, seq);
CREATE INDEX IF NOT EXISTS links_account_created ON links(account_id, created_at);
CREATE TABLE IF NOT EXISTS admin_audit (
	id     INTEGER PRIMARY KEY AUTOINCREMENT,
	at     INTEGER NOT NULL,
	actor  TEXT NOT NULL,
	ip     TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	detail TEXT NOT NULL
);
`

// APIStore persists API accounts, tokens, link metadata and admin logins in
// SQLite. It never holds secret content: ciphertext stays in Database and
// FileStore, and tokens are stored as SHA-256 digests.
type APIStore struct {
	db *sql.DB
}

// APIAccount is the isolation boundary: links belong to an account, and its
// tokens can never see another account's links. Zero limits mean "no limit
// beyond the server's own".
type APIAccount struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Permissions   []string `json:"permissions"`
	Disabled      bool     `json:"disabled"`
	MaxExpiration int32    `json:"max_expiration"`
	MaxBytes      int64    `json:"max_bytes"`
	ForceOneTime  bool     `json:"force_one_time"`
	MonthlyQuota  int64    `json:"monthly_quota"`
	CreatedAt     int64    `json:"created_at"`

	// Read-only usage figures.
	UsedThisMonth int64 `json:"used_this_month"`
	ActiveTokens  int64 `json:"active_tokens"`
}

// AccountToken is one bearer credential of an account.
type AccountToken struct {
	ID          string   `json:"id"`
	AccountID   string   `json:"account_id"`
	Name        string   `json:"name"`
	Prefix      string   `json:"prefix"`
	Permissions []string `json:"permissions"`
	AllowedIPs  []string `json:"allowed_ips"`
	RateLimit   int      `json:"rate_limit"` // requests per minute, 0 = unlimited
	CreatedAt   int64    `json:"created_at"`
	ExpiresAt   int64    `json:"expires_at"` // 0 = never
	RevokedAt   int64    `json:"revoked_at"`
	LastUsedAt  int64    `json:"last_used_at"`
	LastUsedIP  string   `json:"last_used_ip"`
}

func (t AccountToken) active(now int64) bool {
	return t.RevokedAt == 0 && (t.ExpiresAt == 0 || now < t.ExpiresAt)
}

// APILink is the metadata of one link created through the API.
type APILink struct {
	Seq       int64  `json:"-"`
	ID        string `json:"id"`
	TokenID   string `json:"token_id"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	OneTime   bool   `json:"one_time"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	ViewedAt  int64  `json:"viewed_at,omitempty"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
}

// AuditEntry records one admin action or security-relevant API event.
type AuditEntry struct {
	ID     int64  `json:"id"`
	At     int64  `json:"at"`
	Actor  string `json:"actor"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
}

// OpenAPIStore opens (creating if needed) the SQLite database at path.
func OpenAPIStore(path string) (*APIStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Create the file ourselves so it is private; SQLite would use the umask,
	// and it copies this mode to its -wal and -shm files.
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: url.Values{
		"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "foreign_keys(1)"},
		// Take the write lock up front so read-then-write transactions cannot
		// fail halfway with SQLITE_BUSY.
		"_txlock": {"immediate"},
	}.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(apiSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize API database: %w", err)
	}
	return &APIStore{db: db}, nil
}

// Close closes the database.
func (s *APIStore) Close() error { return s.db.Close() }

func (s *APIStore) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func writeAudit(x execer, e AuditEntry) error {
	_, err := x.Exec(`INSERT INTO admin_audit (at, actor, ip, action, target, detail) VALUES (?,?,?,?,?,?)`,
		time.Now().Unix(), e.Actor, e.IP, e.Action, e.Target, e.Detail)
	return err
}

// monthStart returns the first second of the current UTC month, the point
// at which monthly quotas reset.
func monthStart() int64 {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Unix()
}

func splitList(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

// intersect returns the members of a that are also in b.
func intersect(a, b []string) []string {
	out := []string{}
	for _, v := range a {
		if slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// --- Accounts ---

const accountColumns = `a.id, a.name, a.permissions, a.disabled, a.max_expiration, a.max_bytes,
	a.force_one_time, a.monthly_quota, a.created_at`

type scanner interface{ Scan(dest ...any) error }

func accountDest(a *APIAccount, perms *string) []any {
	return []any{&a.ID, &a.Name, perms, &a.Disabled, &a.MaxExpiration, &a.MaxBytes,
		&a.ForceOneTime, &a.MonthlyQuota, &a.CreatedAt}
}

// Accounts returns all accounts, or only the one with the given ID, including
// usage figures.
func (s *APIStore) Accounts(id string) ([]APIAccount, error) {
	now := time.Now().Unix()
	rows, err := s.db.Query(`SELECT `+accountColumns+`,
		(SELECT count(*) FROM links l WHERE l.account_id = a.id AND l.created_at >= ?),
		(SELECT count(*) FROM tokens t WHERE t.account_id = a.id AND t.revoked_at = 0
			AND (t.expires_at = 0 OR t.expires_at > ?))
		FROM accounts a WHERE ? = '' OR a.id = ? ORDER BY a.name`, monthStart(), now, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := []APIAccount{}
	for rows.Next() {
		var a APIAccount
		var perms string
		if err := rows.Scan(append(accountDest(&a, &perms), &a.UsedThisMonth, &a.ActiveTokens)...); err != nil {
			return nil, err
		}
		a.Permissions = splitList(perms)
		accounts = append(accounts, a)
	}
	return accounts, rows.Err()
}

// Account returns one account or errAPINotFound.
func (s *APIStore) Account(id string) (APIAccount, error) {
	if id == "" {
		return APIAccount{}, errAPINotFound
	}
	accounts, err := s.Accounts(id)
	if err != nil {
		return APIAccount{}, err
	}
	if len(accounts) == 0 {
		return APIAccount{}, errAPINotFound
	}
	return accounts[0], nil
}

// CreateAccount stores a new account and returns its ID.
func (s *APIStore) CreateAccount(a APIAccount, audit AuditEntry) (string, error) {
	id, err := urlx.GenerateID()
	if err != nil {
		return "", err
	}
	audit.Target = a.Name
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO accounts (id, name, permissions, disabled, max_expiration, max_bytes,
			force_one_time, monthly_quota, created_at) VALUES (?,?,?,?,?,?,?,?,?)`,
			id, a.Name, strings.Join(a.Permissions, ","), a.Disabled, a.MaxExpiration, a.MaxBytes,
			a.ForceOneTime, a.MonthlyQuota, time.Now().Unix()); err != nil {
			return err
		}
		return writeAudit(tx, audit)
	})
	if isUniqueViolation(err) {
		return "", errNameTaken
	}
	return id, err
}

// UpdateAccount replaces the editable fields of an account.
func (s *APIStore) UpdateAccount(a APIAccount, audit AuditEntry) error {
	audit.Target = a.Name
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE accounts SET name=?, permissions=?, disabled=?, max_expiration=?, max_bytes=?,
			force_one_time=?, monthly_quota=? WHERE id=?`,
			a.Name, strings.Join(a.Permissions, ","), a.Disabled, a.MaxExpiration, a.MaxBytes,
			a.ForceOneTime, a.MonthlyQuota, a.ID)
		if err := requireRow(res, err); err != nil {
			return err
		}
		return writeAudit(tx, audit)
	})
	if isUniqueViolation(err) {
		return errNameTaken
	}
	return err
}

func requireRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errAPINotFound
	}
	return nil
}

// --- Tokens ---

const tokenColumns = `t.id, t.account_id, t.name, t.prefix, t.permissions, t.allowed_ips, t.rate_limit,
	t.created_at, t.expires_at, t.revoked_at, t.last_used_at, t.last_used_ip`

func tokenDest(t *AccountToken, perms, ips *string) []any {
	return []any{&t.ID, &t.AccountID, &t.Name, &t.Prefix, perms, ips, &t.RateLimit,
		&t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.LastUsedIP}
}

func scanToken(row scanner) (AccountToken, error) {
	var t AccountToken
	var perms, ips string
	err := row.Scan(tokenDest(&t, &perms, &ips)...)
	if errors.Is(err, sql.ErrNoRows) {
		return t, errAPINotFound
	}
	t.Permissions, t.AllowedIPs = splitList(perms), splitList(ips)
	return t, err
}

// Tokens lists an account's tokens, newest first.
func (s *APIStore) Tokens(accountID string) ([]AccountToken, error) {
	rows, err := s.db.Query(`SELECT `+tokenColumns+` FROM tokens t WHERE t.account_id=?
		ORDER BY t.created_at DESC, t.rowid DESC`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []AccountToken{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// Token returns one token or errAPINotFound.
func (s *APIStore) Token(id string) (AccountToken, error) {
	return scanToken(s.db.QueryRow(`SELECT `+tokenColumns+` FROM tokens t WHERE t.id=?`, id))
}

const apiTokenPrefix = "urlx_"

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func insertToken(tx *sql.Tx, t *AccountToken) (secret string, err error) {
	random, _, err := generateToken()
	if err != nil {
		return "", err
	}
	secret = apiTokenPrefix + random
	if t.ID, err = urlx.GenerateID(); err != nil {
		return "", err
	}
	t.Prefix = secret[:len(apiTokenPrefix)+4]
	t.CreatedAt = time.Now().Unix()
	_, err = tx.Exec(`INSERT INTO tokens (id, account_id, name, hash, prefix, permissions, allowed_ips, rate_limit,
		created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.AccountID, t.Name, hashToken(secret), t.Prefix, strings.Join(t.Permissions, ","),
		strings.Join(t.AllowedIPs, ","), t.RateLimit, t.CreatedAt, t.ExpiresAt)
	return secret, err
}

// CreateToken stores a new token and returns the plaintext credential, which
// cannot be recovered afterwards.
func (s *APIStore) CreateToken(t AccountToken, audit AuditEntry) (secret string, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		if secret, err = insertToken(tx, &t); err != nil {
			return err
		}
		audit.Target = t.Name + " (" + t.Prefix + "…)"
		return writeAudit(tx, audit)
	})
	return secret, err
}

// UpdateToken replaces the editable fields of an active token.
func (s *APIStore) UpdateToken(t AccountToken, audit AuditEntry) error {
	audit.Target = t.Name + " (" + t.Prefix + "…)"
	return s.tx(func(tx *sql.Tx) error {
		now := time.Now().Unix()
		res, err := tx.Exec(`UPDATE tokens SET name=?, permissions=?, allowed_ips=?, rate_limit=?, expires_at=?
			WHERE id=? AND revoked_at=0 AND (expires_at=0 OR expires_at>?)`,
			t.Name, strings.Join(t.Permissions, ","), strings.Join(t.AllowedIPs, ","), t.RateLimit, t.ExpiresAt, t.ID, now)
		if err := requireRow(res, err); err != nil {
			if errors.Is(err, errAPINotFound) {
				return errTokenInactive
			}
			return err
		}
		return writeAudit(tx, audit)
	})
}

// RevokeToken permanently disables a token. Revoking twice is a no-op.
func (s *APIStore) RevokeToken(id string, audit AuditEntry) error {
	return s.tx(func(tx *sql.Tx) error {
		t, err := scanToken(tx.QueryRow(`SELECT `+tokenColumns+` FROM tokens t WHERE t.id=?`, id))
		if err != nil || t.RevokedAt != 0 {
			return err
		}
		if _, err := tx.Exec(`UPDATE tokens SET revoked_at=? WHERE id=?`, time.Now().Unix(), id); err != nil {
			return err
		}
		audit.Target = t.Name + " (" + t.Prefix + "…)"
		return writeAudit(tx, audit)
	})
}

// RotateToken issues a replacement with the same settings and lifetime, and
// lets the old token expire after grace so clients can switch over.
func (s *APIStore) RotateToken(id string, grace time.Duration, audit AuditEntry) (secret string, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		old, err := scanToken(tx.QueryRow(`SELECT `+tokenColumns+` FROM tokens t WHERE t.id=?`, id))
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		if !old.active(now) {
			return errTokenInactive
		}
		next := old
		if old.ExpiresAt != 0 {
			next.ExpiresAt = now + (old.ExpiresAt - old.CreatedAt)
		}
		if secret, err = insertToken(tx, &next); err != nil {
			return err
		}
		end := now + int64(grace.Seconds())
		if old.ExpiresAt != 0 {
			end = min(end, old.ExpiresAt)
		}
		if _, err := tx.Exec(`UPDATE tokens SET expires_at=? WHERE id=?`, end, id); err != nil {
			return err
		}
		audit.Target = old.Name + " (" + old.Prefix + "… → " + next.Prefix + "…)"
		audit.Detail = "old token valid for " + grace.String()
		return writeAudit(tx, audit)
	})
	return secret, err
}

// Authenticate resolves a presented bearer credential to its token and
// account. Unknown, revoked, expired and disabled credentials are
// indistinguishable to the caller.
func (s *APIStore) Authenticate(presented string) (AccountToken, APIAccount, error) {
	var t AccountToken
	var a APIAccount
	if !strings.HasPrefix(presented, apiTokenPrefix) {
		return t, a, errAPINotFound
	}
	var tokenPerms, ips, accountPerms string
	err := s.db.QueryRow(`SELECT `+tokenColumns+`, `+accountColumns+`
		FROM tokens t JOIN accounts a ON a.id = t.account_id WHERE t.hash=?`, hashToken(presented)).
		Scan(append(tokenDest(&t, &tokenPerms, &ips), accountDest(&a, &accountPerms)...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return t, a, errAPINotFound
	}
	if err != nil {
		return t, a, err
	}
	if a.Disabled || !t.active(time.Now().Unix()) {
		return t, a, errAPINotFound
	}
	a.Permissions = splitList(accountPerms)
	t.AllowedIPs = splitList(ips)
	// Intersect at use time so narrowing an account takes effect immediately.
	t.Permissions = intersect(splitList(tokenPerms), a.Permissions)
	return t, a, nil
}

// TouchToken records token use, at most once a minute per client IP so reads
// do not turn into a write per request.
func (s *APIStore) TouchToken(t AccountToken, ip string) error {
	now := time.Now().Unix()
	if t.LastUsedIP == ip && now-t.LastUsedAt < 60 {
		return nil
	}
	_, err := s.db.Exec(`UPDATE tokens SET last_used_at=?, last_used_ip=? WHERE id=?`, now, ip, t.ID)
	return err
}

// ipAllowed reports whether ip matches the allowlist. An empty list allows
// every address; an unparsable client address matches nothing.
func ipAllowed(allowed []string, ip string) bool {
	if len(allowed) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, entry := range allowed {
		if p, err := netip.ParsePrefix(entry); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseIPAllowlist normalizes addresses and CIDR blocks to canonical CIDR.
func ParseIPAllowlist(entries []string) ([]string, error) {
	out := []string{}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, addrErr := netip.ParseAddr(entry)
			if addrErr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("%q is not an IP address or CIDR block", entry)
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: write IPv4 ranges in IPv4 form", entry)
		}
		if canonical := p.Masked().String(); !slices.Contains(out, canonical) {
			out = append(out, canonical)
		}
	}
	return out, nil
}

// --- Links ---

// ReserveLink records a link before its content is stored, enforcing the
// monthly quota in the same statement so concurrent requests cannot exceed it.
func (s *APIStore) ReserveLink(t AccountToken, quota int64, l APILink) error {
	res, err := s.db.Exec(`INSERT INTO links (id, account_id, token_id, kind, one_time, created_at, expires_at)
		SELECT ?,?,?,?,?,?,? WHERE ? = 0
			OR (SELECT count(*) FROM links WHERE account_id=? AND created_at>=?) < ?`,
		l.ID, t.AccountID, t.ID, l.Kind, l.OneTime, l.CreatedAt, l.ExpiresAt,
		quota, t.AccountID, monthStart(), quota)
	if err := requireRow(res, err); err != nil {
		if errors.Is(err, errAPINotFound) {
			return errQuotaExceeded
		}
		return err
	}
	return nil
}

// ReleaseLink removes a reservation whose content was never stored.
func (s *APIStore) ReleaseLink(id string) error {
	_, err := s.db.Exec(`DELETE FROM links WHERE id=?`, id)
	return err
}

// MarkLinkViewed records the first time a link was opened. IDs that do not
// belong to an API link are ignored.
func (s *APIStore) MarkLinkViewed(id string) error {
	_, err := s.db.Exec(`UPDATE links SET viewed_at=? WHERE id=? AND viewed_at=0`, time.Now().Unix(), id)
	return err
}

// MarkLinkRevoked records that a link was deleted before it ended.
func (s *APIStore) MarkLinkRevoked(id string) error {
	_, err := s.db.Exec(`UPDATE links SET revoked_at=? WHERE id=? AND revoked_at=0`, time.Now().Unix(), id)
	return err
}

// linkStatusSQL derives a link's status; its single placeholder is the
// current time. A link that allows several views stays active after the first.
const linkStatusSQL = `CASE WHEN revoked_at > 0 THEN 'revoked'
	WHEN one_time = 1 AND viewed_at > 0 THEN 'viewed'
	WHEN expires_at <= ? THEN 'expired' ELSE 'active' END`

const linkColumns = `seq, id, token_id, kind, one_time, created_at, expires_at, viewed_at, revoked_at, status`

func scanLink(row scanner) (APILink, error) {
	var l APILink
	err := row.Scan(&l.Seq, &l.ID, &l.TokenID, &l.Kind, &l.OneTime, &l.CreatedAt, &l.ExpiresAt,
		&l.ViewedAt, &l.RevokedAt, &l.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return l, errAPINotFound
	}
	return l, err
}

// Link returns one link of the account. A link of another account is
// reported as not found, exactly like one that never existed.
func (s *APIStore) Link(accountID, id string) (APILink, error) {
	return scanLink(s.db.QueryRow(`SELECT `+linkColumns+` FROM (SELECT *, `+linkStatusSQL+` AS status FROM links)
		WHERE account_id=? AND id=?`, time.Now().Unix(), accountID, id))
}

// Links lists an account's links, newest first. before is the Seq to continue
// after (0 starts at the newest); status filters when non-empty.
func (s *APIStore) Links(accountID, status string, before int64, limit int) ([]APILink, error) {
	rows, err := s.db.Query(`SELECT `+linkColumns+` FROM (SELECT *, `+linkStatusSQL+` AS status FROM links)
		WHERE account_id=? AND (?='' OR status=?) AND (?=0 OR seq<?) ORDER BY seq DESC LIMIT ?`,
		time.Now().Unix(), accountID, status, status, before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []APILink{}
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		links = append(links, l)
	}
	return links, rows.Err()
}

// --- Audit and retention ---

// WriteAudit records an event that has no accompanying data change.
func (s *APIStore) WriteAudit(e AuditEntry) error { return writeAudit(s.db, e) }

// AuditLog returns entries newest first, continuing below the ID before.
func (s *APIStore) AuditLog(before int64, limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT id, at, actor, ip, action, target, detail FROM admin_audit
		WHERE ?=0 OR id<? ORDER BY id DESC LIMIT ?`, before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// Purge deletes link metadata and audit entries that ended more than
// retention ago, and stale admin sessions.
func (s *APIStore) Purge(retention time.Duration) error {
	now := time.Now().Unix()
	cutoff := now - int64(retention.Seconds())
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM links WHERE CASE
			WHEN revoked_at > 0 THEN revoked_at
			WHEN one_time = 1 AND viewed_at > 0 THEN viewed_at
			ELSE expires_at END < ?`, cutoff); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM admin_audit WHERE at < ?`, cutoff); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM admin_sessions WHERE created_at < ? OR seen_at < ?`,
			now-int64(adminSessionMaxAge.Seconds()), now-int64(adminSessionIdle.Seconds()))
		return err
	})
}

// StartAPIRetention purges expired metadata now and then hourly until ctx ends.
func StartAPIRetention(ctx context.Context, s *APIStore, retention time.Duration, logger *zap.Logger) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := s.Purge(retention); err != nil {
			logger.Error("API retention cleanup failed", zap.Error(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
