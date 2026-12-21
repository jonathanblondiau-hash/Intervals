package auth

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var noValidation = func(*Code) error { return nil }

func TestSaveAuthCode_And_ValidateAndConsumeAuthCode(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	code := &Code{
		Code:                "test-code",
		ClientID:            "client-1",
		RedirectURI:         "http://localhost/callback",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		GitHubUsername:       "alice",
		Scopes:              []string{"mcp"},
		ExpiresAt:           now.Add(10 * time.Minute),
	}

	if err := store.SaveAuthCode(code); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	got, err := store.ValidateAndConsumeAuthCode("test-code", now, noValidation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got.Code != "test-code" {
		t.Fatalf("expected code 'test-code', got %q", got.Code)
	}

	if got.ClientID != "client-1" {
		t.Fatalf("expected client ID 'client-1', got %q", got.ClientID)
	}

	if got.GitHubUsername != "alice" {
		t.Fatalf("expected GitHub username 'alice', got %q", got.GitHubUsername)
	}
}

func TestValidateAndConsumeAuthCode_OneTimeUse(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	code := &Code{
		Code:      "one-time-code",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	}

	if err := store.SaveAuthCode(code); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	_, err := store.ValidateAndConsumeAuthCode("one-time-code", now, noValidation)
	if err != nil {
		t.Fatalf("first consume should succeed: %v", err)
	}

	_, err = store.ValidateAndConsumeAuthCode("one-time-code", now, noValidation)
	if err == nil {
		t.Fatal("second consume should fail")
	}

	if err != errAuthCodeNotFound {
		t.Fatalf("expected errAuthCodeNotFound, got %v", err)
	}
}

func TestValidateAndConsumeAuthCode_Expired(t *testing.T) {
	t.Parallel()

	store := NewStore()
	past := time.Now().Add(-10 * time.Minute)

	code := &Code{
		Code:      "expired-code",
		ClientID:  "client-1",
		ExpiresAt: past,
	}

	if err := store.SaveAuthCode(code); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	_, err := store.ValidateAndConsumeAuthCode("expired-code", time.Now(), noValidation)
	if err == nil {
		t.Fatal("expected error for expired code")
	}

	if err != errAuthCodeExpired {
		t.Fatalf("expected errAuthCodeExpired, got %v", err)
	}
}

func TestValidateAndConsumeAuthCode_ExpiredCodeIsDeletedFromStore(t *testing.T) {
	t.Parallel()

	store := NewStore()
	past := time.Now().Add(-10 * time.Minute)

	code := &Code{
		Code:      "expired-deleted-code",
		ClientID:  "client-1",
		ExpiresAt: past,
	}

	if err := store.SaveAuthCode(code); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	_, _ = store.ValidateAndConsumeAuthCode("expired-deleted-code", time.Now(), noValidation)

	_, err := store.ValidateAndConsumeAuthCode("expired-deleted-code", time.Now(), noValidation)
	if err != errAuthCodeNotFound {
		t.Fatalf("expected errAuthCodeNotFound after consuming expired code, got %v", err)
	}
}

func TestValidateAndConsumeAuthCode_NotFound(t *testing.T) {
	t.Parallel()

	store := NewStore()

	_, err := store.ValidateAndConsumeAuthCode("nonexistent", time.Now(), noValidation)
	if err == nil {
		t.Fatal("expected error for nonexistent code")
	}

	if err != errAuthCodeNotFound {
		t.Fatalf("expected errAuthCodeNotFound, got %v", err)
	}
}

func TestValidateAndConsumeAuthCode_ValidationFailureDoesNotConsume(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	if err := store.SaveAuthCode(&Code{
		Code:      "validate-fail-code",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	validationErr := errors.New("validation failed")

	_, err := store.ValidateAndConsumeAuthCode("validate-fail-code", now, func(*Code) error {
		return validationErr
	})
	if err != validationErr {
		t.Fatalf("expected validation error, got %v", err)
	}

	// Code should still exist after failed validation.
	got, err := store.GetAuthCode("validate-fail-code", now)
	if err != nil {
		t.Fatalf("code should still exist after validation failure: %v", err)
	}

	if got.Code != "validate-fail-code" {
		t.Fatalf("expected 'validate-fail-code', got %q", got.Code)
	}
}

func TestGetAuthCode_Success(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	code := &Code{
		Code:                "get-code",
		ClientID:            "client-1",
		RedirectURI:         "http://localhost/callback",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		GitHubUsername:       "alice",
		Scopes:              []string{"mcp"},
		ExpiresAt:           now.Add(10 * time.Minute),
	}

	if err := store.SaveAuthCode(code); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	got, err := store.GetAuthCode("get-code", now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got.Code != "get-code" {
		t.Fatalf("expected code 'get-code', got %q", got.Code)
	}

	if got.ClientID != "client-1" {
		t.Fatalf("expected client ID 'client-1', got %q", got.ClientID)
	}
}

func TestGetAuthCode_DoesNotDelete(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	if err := store.SaveAuthCode(&Code{
		Code:      "persistent-code",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	_, err := store.GetAuthCode("persistent-code", now)
	if err != nil {
		t.Fatalf("first get should succeed: %v", err)
	}

	_, err = store.GetAuthCode("persistent-code", now)
	if err != nil {
		t.Fatalf("second get should also succeed (not deleted): %v", err)
	}
}

func TestGetAuthCode_NotFound(t *testing.T) {
	t.Parallel()

	store := NewStore()

	_, err := store.GetAuthCode("nonexistent", time.Now())
	if err != errAuthCodeNotFound {
		t.Fatalf("expected errAuthCodeNotFound, got %v", err)
	}
}

func TestGetAuthCode_Expired(t *testing.T) {
	t.Parallel()

	store := NewStore()
	past := time.Now().Add(-10 * time.Minute)

	if err := store.SaveAuthCode(&Code{
		Code:      "expired-get-code",
		ClientID:  "client-1",
		ExpiresAt: past,
	}); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	_, err := store.GetAuthCode("expired-get-code", time.Now())
	if err != errAuthCodeExpired {
		t.Fatalf("expected errAuthCodeExpired, got %v", err)
	}
}

func TestDeleteAuthCode(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	if err := store.SaveAuthCode(&Code{
		Code:      "delete-me",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("saving auth code: %v", err)
	}

	store.DeleteAuthCode("delete-me")

	_, err := store.GetAuthCode("delete-me", now)
	if err != errAuthCodeNotFound {
		t.Fatalf("expected errAuthCodeNotFound after delete, got %v", err)
	}
}

func TestDeleteAuthCode_Nonexistent(t *testing.T) {
	t.Parallel()

	store := NewStore()

	// Should not panic on nonexistent key.
	store.DeleteAuthCode("does-not-exist")
}

func TestSaveAuthCode_MaxAuthCodesLimit(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	for i := range maxAuthCodes {
		err := store.SaveAuthCode(&Code{
			Code:      fmt.Sprintf("code-%d", i),
			ClientID:  "client-1",
			ExpiresAt: now.Add(10 * time.Minute),
		})
		if err != nil {
			t.Fatalf("unexpected error saving auth code %d: %v", i, err)
		}
	}

	err := store.SaveAuthCode(&Code{
		Code:      "one-too-many",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	})
	if err != errMaxAuthCodesReached {
		t.Fatalf("expected errMaxAuthCodesReached, got %v", err)
	}
}

func TestSaveAuthCode_AutoEvictsExpiredOnCapHit(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	for i := range maxAuthCodes {
		err := store.SaveAuthCode(&Code{
			Code:      fmt.Sprintf("expired-code-%d", i),
			ClientID:  "client-1",
			ExpiresAt: now.Add(-5 * time.Minute),
		})
		if err != nil {
			t.Fatalf("saving auth code %d: %v", i, err)
		}
	}

	err := store.SaveAuthCode(&Code{
		Code:      "fresh-code",
		ClientID:  "client-1",
		ExpiresAt: now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("expected auto-eviction to free slots, got %v", err)
	}

	got, err := store.GetAuthCode("fresh-code", now)
	if err != nil {
		t.Fatalf("expected new code to exist: %v", err)
	}

	if got.Code != "fresh-code" {
		t.Fatalf("expected 'fresh-code', got %q", got.Code)
	}
}

func TestStopCleanup_Idempotent(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.StartCleanup()

	store.StopCleanup()
	store.StopCleanup()
}

func TestMarkRefreshTokenUsed(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	if !store.MarkRefreshTokenUsed("rt", now.Add(time.Hour)) {
		t.Fatal("first use must be accepted")
	}

	if store.MarkRefreshTokenUsed("rt", now.Add(time.Hour)) {
		t.Fatal("second use must be rejected")
	}
}

func TestEvictExpired(t *testing.T) {
	t.Parallel()

	store := NewStore()
	now := time.Now()

	for id, expiresAt := range map[string]time.Time{"old": now.Add(-time.Minute), "live": now.Add(time.Minute)} {
		if err := store.SaveAuthCode(&Code{Code: id, ExpiresAt: expiresAt}); err != nil {
			t.Fatalf("saving code: %v", err)
		}

		store.MarkRefreshTokenUsed(id, expiresAt)
	}

	store.evictExpired(now)

	if _, live := store.authCodes["live"]; !live || len(store.authCodes) != 1 {
		t.Fatalf("expected only the live code, got %v", store.authCodes)
	}

	if _, live := store.usedRefresh["live"]; !live || len(store.usedRefresh) != 1 {
		t.Fatalf("expected only the live used token, got %v", store.usedRefresh)
	}
}
