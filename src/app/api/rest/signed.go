package rest

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

const signedParts = 2

var (
	errInvalidSignature = errors.New("invalid or tampered signed value")
	errUnknownClient    = errors.New("unknown client")
	errInvalidRefresh   = errors.New("refresh token is invalid or expired")
)

// registeredClient is the content of a client_id. The client_id is the signed
// registration itself, so the server does not have to remember its clients.
type registeredClient struct {
	RedirectURIs []string `json:"r"`
	ClientName   string   `json:"n,omitempty"`
	GrantTypes   []string `json:"g"`
	CreatedAt    int64    `json:"t"`
}

// refreshToken is the content of a signed refresh token.
type refreshToken struct {
	ID         string   `json:"id"`
	ClientHash string   `json:"c"`
	Username   string   `json:"u"`
	Scopes     []string `json:"s"`
	ExpiresAt  int64    `json:"e"`
}

// deriveKey derives a purpose-specific HMAC key from the JWT secret using HKDF, so
// a value signed for one purpose is never valid for another.
func deriveKey(secret []byte, purpose string) ([]byte, error) {
	key := make([]byte, sha256.Size)

	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, []byte(purpose)), key); err != nil {
		return nil, fmt.Errorf("reading HKDF output: %w", err)
	}

	return key, nil
}

// signValue returns base64url(json(value)) + "." + base64url(hmac).
func signValue(key []byte, value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("marshaling signed value: %w", err)
	}

	payload := base64.RawURLEncoding.EncodeToString(data)

	return payload + "." + base64.RawURLEncoding.EncodeToString(computeMAC(key, payload)), nil
}

// openValue verifies a string made by signValue and unmarshals its content.
func openValue(key []byte, signed string, value any) error {
	parts := strings.SplitN(signed, ".", signedParts)
	if len(parts) != signedParts {
		return errInvalidSignature
	}

	mac, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac, computeMAC(key, parts[0])) {
		return errInvalidSignature
	}

	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidSignature, err)
	}

	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("%w: %w", errInvalidSignature, err)
	}

	return nil
}

func computeMAC(key []byte, payload string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))

	return mac.Sum(nil)
}

func hashClientID(clientID string) string {
	digest := sha256.Sum256([]byte(clientID))

	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// getClient recovers a registered client from its client_id.
func (h *Handler) getClient(clientID string) (*registeredClient, error) {
	var client registeredClient

	if err := openValue(h.clientKey, clientID, &client); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnknownClient, err)
	}

	return &client, nil
}

// issueRefreshToken creates a signed refresh token bound to a client and a user.
func (h *Handler) issueRefreshToken(clientID, username string, scopes []string, now time.Time) (string, error) {
	tokenID, err := generateRandomString(refreshTokenIDLength)
	if err != nil {
		return "", err
	}

	return signValue(h.refreshKey, refreshToken{
		ID:         tokenID,
		ClientHash: hashClientID(clientID),
		Username:   username,
		Scopes:     scopes,
		ExpiresAt:  now.Add(refreshTokenTTL).Unix(),
	})
}

// consumeRefreshToken verifies a refresh token and marks it as used. The user is
// checked against the allowlist again, so removing a user takes effect at the next
// refresh. A token presented by the wrong client is rejected without being consumed.
func (h *Handler) consumeRefreshToken(signed, clientID string, now time.Time) (*refreshToken, error) {
	var token refreshToken

	if err := openValue(h.refreshKey, signed, &token); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidRefresh, err)
	}

	expiresAt := time.Unix(token.ExpiresAt, 0)

	if token.ClientHash != hashClientID(clientID) || now.After(expiresAt) || !h.userAllowed(token.Username) {
		return nil, errInvalidRefresh
	}

	if !h.store.MarkRefreshTokenUsed(token.ID, expiresAt) {
		return nil, errInvalidRefresh
	}

	return &token, nil
}

func (h *Handler) userAllowed(username string) bool {
	return len(h.allowedUsers) == 0 || h.allowedUsers.Contains(username)
}
