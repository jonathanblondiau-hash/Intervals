package auth

import (
	"errors"
	"sync"
	"time"
)

const (
	cleanupInterval  = 5 * time.Minute
	maxAuthCodes     = 10000
)

var (
	errAuthCodeNotFound      = errors.New("authorization code not found")
	errAuthCodeExpired       = errors.New("authorization code has expired")
	errMaxAuthCodesReached   = errors.New("maximum number of authorization codes reached")
)

// Code represents an OAuth 2.1 authorization code stored in memory.
type Code struct {
	Code                string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	GitHubUsername       string
	Scopes              []string
	ExpiresAt           time.Time
}

// Store is a thread-safe in-memory store for short-lived OAuth state: pending
// authorization codes and the IDs of refresh tokens already rotated.
// Registered clients and refresh tokens are not kept here: they are signed,
// self-contained values, so they survive a restart of the server.
type Store struct {
	mu            sync.RWMutex
	authCodes     map[string]*Code
	usedRefresh   map[string]time.Time
	stopCleanup   chan struct{}
	stopOnce      sync.Once
}

// NewStore creates a new empty Store.
func NewStore() *Store {
	return &Store{
		authCodes:     make(map[string]*Code),
		usedRefresh:   make(map[string]time.Time),
		stopCleanup:   make(chan struct{}),
	}
}

// StartCleanup begins periodic eviction of expired entries.
func (s *Store) StartCleanup() {
	go func() {
		ticker := time.NewTicker(cleanupInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				s.evictExpired(time.Now())
			case <-s.stopCleanup:
				return
			}
		}
	}()
}

// StopCleanup stops the periodic cleanup goroutine. It is safe to call multiple times.
func (s *Store) StopCleanup() {
	s.stopOnce.Do(func() {
		close(s.stopCleanup)
	})
}

// evictExpired removes all expired auth codes and used refresh token IDs.
func (s *Store) evictExpired(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.evictExpiredLocked(now)
}

// evictExpiredLocked is the lock-free version of evictExpired.
// The caller must hold s.mu.
func (s *Store) evictExpiredLocked(now time.Time) {
	for key, ac := range s.authCodes {
		if now.After(ac.ExpiresAt) {
			delete(s.authCodes, key)
		}
	}

	for id, expiresAt := range s.usedRefresh {
		if now.After(expiresAt) {
			delete(s.usedRefresh, id)
		}
	}
}

// SaveAuthCode stores an authorization code. Returns an error if the maximum number
// of authorization codes has been reached. When the cap is hit, expired codes
// are evicted first before rejecting the request.
func (s *Store) SaveAuthCode(code *Code) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.authCodes) >= maxAuthCodes {
		s.evictExpiredLocked(time.Now())
	}

	if len(s.authCodes) >= maxAuthCodes {
		return errMaxAuthCodesReached
	}

	s.authCodes[code.Code] = code

	return nil
}

// GetAuthCode retrieves an authorization code without deleting it.
// Returns a copy to prevent callers from mutating store data.
// Returns an error if the code is not found or has expired.
func (s *Store) GetAuthCode(code string, now time.Time) (*Code, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ac, ok := s.authCodes[code]
	if !ok {
		return nil, errAuthCodeNotFound
	}

	if now.After(ac.ExpiresAt) {
		return nil, errAuthCodeExpired
	}

	cp := *ac
	cp.Scopes = cloneStrings(ac.Scopes)

	return &cp, nil
}

// DeleteAuthCode deletes an authorization code by key.
func (s *Store) DeleteAuthCode(code string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.authCodes, code)
}

// ValidateAndConsumeAuthCode atomically retrieves, validates, and deletes an authorization code.
// The validate function is called under the store's write lock. If validate returns an error,
// the code is NOT consumed (allowing retry with correct parameters).
// Returns an error if the code is not found, has expired, or fails validation.
func (s *Store) ValidateAndConsumeAuthCode(
	code string, now time.Time, validate func(*Code) error,
) (*Code, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ac, ok := s.authCodes[code]
	if !ok {
		return nil, errAuthCodeNotFound
	}

	if now.After(ac.ExpiresAt) {
		delete(s.authCodes, code)

		return nil, errAuthCodeExpired
	}

	if err := validate(ac); err != nil {
		return nil, err
	}

	delete(s.authCodes, code)

	cp := *ac
	cp.Scopes = cloneStrings(ac.Scopes)

	return &cp, nil
}

// MarkRefreshTokenUsed records that a refresh token was rotated. It returns false
// if the token had already been used. The record is lost on restart; until then,
// a rotated token cannot be replayed.
func (s *Store) MarkRefreshTokenUsed(id string, expiresAt time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, used := s.usedRefresh[id]; used {
		return false
	}

	s.usedRefresh[id] = expiresAt

	return true
}

func cloneStrings(src []string) []string {
	if src == nil {
		return nil
	}

	dst := make([]string, len(src))
	copy(dst, src)

	return dst
}
