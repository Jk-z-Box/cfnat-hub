package server

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	sessionCookieName = "shodan_panel_session"
	flashCookieName   = "panel_flash"
	pbkdf2Iterations  = 200000
	pbkdf2KeyLen      = 32
	sessionTTL        = 24 * time.Hour
)

// HashPassword produces base64-encoded salt and PBKDF2-HMAC-SHA256 digest matching Python's
// hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000).
func HashPassword(password, saltB64 string) (string, string, error) {
	var salt []byte
	var err error
	if saltB64 != "" {
		salt, err = base64.StdEncoding.DecodeString(saltB64)
		if err != nil {
			return "", "", err
		}
	} else {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", "", err
		}
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(digest), nil
}

// VerifyPassword checks password against base64 salt/digest from config.json.
func VerifyPassword(password, saltB64, hashB64 string) bool {
	if saltB64 == "" || hashB64 == "" {
		return false
	}
	_, candidate, err := HashPassword(password, saltB64)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(candidate), []byte(hashB64))
}

type sessionEntry struct {
	Username string
	Expires  time.Time
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]sessionEntry
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]sessionEntry)}
}

func (s *sessionStore) create(username string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	sid := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sid] = sessionEntry{Username: username, Expires: time.Now().Add(sessionTTL)}
	return sid
}

func (s *sessionStore) valid(sid string) bool {
	if sid == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.sessions[sid]
	if !ok {
		return false
	}
	if time.Now().After(item.Expires) {
		delete(s.sessions, sid)
		return false
	}
	item.Expires = time.Now().Add(sessionTTL)
	s.sessions[sid] = item
	return true
}

func (s *sessionStore) delete(sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sid)
}

// deleteExcept revokes all sessions except keepSID and returns the revoked session IDs.
func (s *sessionStore) deleteExcept(keepSID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var revoked []string
	for sid := range s.sessions {
		if sid == keepSID {
			continue
		}
		revoked = append(revoked, sid)
		delete(s.sessions, sid)
	}
	return revoked
}

func setFlash(w http.ResponseWriter, msg string) {
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookieName,
		Value:    url.QueryEscape(msg),
		Path:     "/",
		MaxAge:   15,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func popFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(flashCookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	val, err := url.QueryUnescape(c.Value)
	if err != nil {
		return c.Value
	}
	return val
}
