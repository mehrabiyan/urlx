package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; every authenticator app supports it
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	adminSessionMaxAge = 12 * time.Hour
	adminSessionIdle   = 30 * time.Minute
	totpPeriod         = 30
)

var adminUsername = regexp.MustCompile(`^[a-zA-Z0-9._@-]{1,64}$`)

// AdminCredentials are shown once, on the terminal that created the admin.
type AdminCredentials struct {
	Username, Password, TOTPSecret, TOTPURI string
}

// argon2Slots bounds concurrent password hashing (19 MiB each), so a login
// flood cannot exhaust memory.
var argon2Slots = make(chan struct{}, 4)

func hashPassword(password string, salt []byte) []byte {
	argon2Slots <- struct{}{}
	defer func() { <-argon2Slots }()
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
}

// ResetAdmin creates the admin, or replaces the password and authenticator of
// an existing one and signs them out everywhere. Both credentials are
// generated, never chosen, so a guessable admin password cannot exist.
func (s *APIStore) ResetAdmin(username string) (AdminCredentials, error) {
	if !adminUsername.MatchString(username) {
		return AdminCredentials{}, errors.New("admin username may only contain letters, digits and . _ @ -")
	}
	raw := make([]byte, 18+16+20)
	if _, err := rand.Read(raw); err != nil {
		return AdminCredentials{}, err
	}
	password := base64.RawURLEncoding.EncodeToString(raw[:18])
	salt, key := raw[18:34], raw[34:]
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO admins (username, pw_hash, pw_salt, totp_key) VALUES (?,?,?,?)
			ON CONFLICT(username) DO UPDATE SET pw_hash=excluded.pw_hash, pw_salt=excluded.pw_salt,
			totp_key=excluded.totp_key, totp_last=0`, username, hashPassword(password, salt), salt, key); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM admin_sessions WHERE username=?`, username); err != nil {
			return err
		}
		return writeAudit(tx, AuditEntry{Actor: "command line", Action: "admin.credentials_reset", Target: username})
	})
	if err != nil {
		return AdminCredentials{}, err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	return AdminCredentials{
		Username: username, Password: password, TOTPSecret: secret,
		TOTPURI: "otpauth://totp/urlx:" + url.PathEscape(username) + "?secret=" + secret + "&issuer=urlx",
	}, nil
}

// totpCode computes the RFC 6238 code (SHA-1, 6 digits) for a time step.
func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1_000_000)
}

var errBadLogin = errors.New("invalid username, password or code")

// Login checks all three factors and opens a session. Every failure returns
// errBadLogin after the same password hashing work, so a caller cannot learn
// which part was wrong or whether the username exists.
func (s *APIStore) Login(username, password, code string) (session string, err error) {
	var hash, salt, key []byte
	var last int64
	err = s.db.QueryRow(`SELECT pw_hash, pw_salt, totp_key, totp_last FROM admins WHERE username=?`, username).
		Scan(&hash, &salt, &key, &last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	known := err == nil
	if !known {
		salt, key = make([]byte, 16), make([]byte, 20)
	}
	passwordOK := subtle.ConstantTimeCompare(hashPassword(password, salt), hash) == 1

	// Accept one step either side for clock drift between server and phone.
	now := time.Now().Unix()
	var matched int64
	for step := now/totpPeriod - 1; step <= now/totpPeriod+1; step++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(key, step)), []byte(code)) == 1 {
			matched = step
		}
	}
	if !known || !passwordOK || matched <= last {
		return "", errBadLogin
	}

	token, tokenHash, err := generateToken()
	if err != nil {
		return "", err
	}
	err = s.tx(func(tx *sql.Tx) error {
		// Burn the code: each one opens at most one session, even when two
		// logins race with it. Matching pw_hash also fences a login that
		// started before the credentials were reset.
		res, err := tx.Exec(`UPDATE admins SET totp_last=? WHERE username=? AND totp_last<? AND pw_hash=?`,
			matched, username, matched, hash)
		if err := requireRow(res, err); err != nil {
			if errors.Is(err, errAPINotFound) {
				return errBadLogin
			}
			return err
		}
		_, err = tx.Exec(`INSERT INTO admin_sessions (hash, username, created_at, seen_at) VALUES (?,?,?,?)`,
			tokenHash, username, now, now)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// SessionUser returns the admin a session belongs to, or "" when it is
// unknown, idle for too long or past its maximum age.
func (s *APIStore) SessionUser(token string) (string, error) {
	if token == "" {
		return "", nil
	}
	now := time.Now().Unix()
	var username string
	var seen int64
	err := s.db.QueryRow(`SELECT username, seen_at FROM admin_sessions WHERE hash=? AND created_at>? AND seen_at>?`,
		hashToken(token), now-int64(adminSessionMaxAge.Seconds()), now-int64(adminSessionIdle.Seconds())).
		Scan(&username, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if now-seen >= 60 {
		_, err = s.db.Exec(`UPDATE admin_sessions SET seen_at=? WHERE hash=?`, now, hashToken(token))
	}
	return username, err
}

// Logout ends a session.
func (s *APIStore) Logout(token string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE hash=?`, hashToken(token))
	return err
}

// adminExists reports whether username is a known admin.
func (s *APIStore) adminExists(username string) bool {
	var one int
	return s.db.QueryRow(`SELECT 1 FROM admins WHERE username=?`, username).Scan(&one) == nil
}
