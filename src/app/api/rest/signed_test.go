package rest

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0xalexb/intervals-icu-mcp/src/app/auth"
)

const claudeCallback = "https://claude.ai/api/mcp/auth_callback"

func refresh(t *testing.T, h *Handler, token, clientID string) int {
	t.Helper()

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {clientID}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	h.HandleToken(rec, req)

	return rec.Code
}

func TestRefreshToken_SurvivesRestart(t *testing.T) {
	t.Parallel()

	clientID := testClientID("my-client")
	token := signTestRefreshToken(t, newTestHandler("", ""), clientID, "alice", time.Now().Add(time.Hour))

	if code := refresh(t, newTestHandler("", ""), token, clientID); code != http.StatusOK {
		t.Fatalf("expected a restarted server to accept the token, got %d", code)
	}
}

func TestRefreshToken_Rejected(t *testing.T) {
	t.Parallel()

	h := newTestHandler("", "")
	clientID := testClientID("my-client")
	hour := time.Now().Add(time.Hour)
	valid := signTestRefreshToken(t, h, clientID, "alice", hour)

	tests := map[string]struct{ token, clientID string }{
		"user removed from allowlist": {signTestRefreshToken(t, h, clientID, "mallory", hour), clientID},
		"tampered payload":            {"x" + valid, clientID},
		"client_id used as token":     {clientID, clientID},
		"token used as client_id":     {valid, valid},
		"other client":                {valid, testClientID("client-b")},
	}

	for name, tt := range tests {
		if code := refresh(t, h, tt.token, tt.clientID); code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", name, code)
		}
	}

	if code := refresh(t, h, valid, clientID); code != http.StatusOK {
		t.Errorf("rejected attempts must not consume the token, got %d", code)
	}
}

func TestAllowedRedirectURIs(t *testing.T) {
	t.Parallel()

	h := newTestHandler("", "")
	h.redirectURIs = auth.NewAllowedRedirectURIs(claudeCallback + ", https://claude.com/api/mcp/auth_callback")

	register := func(uri string) int {
		body := strings.NewReader(`{"redirect_uris": ["` + uri + `"]}`)
		rec := httptest.NewRecorder()
		h.HandleRegister(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth/register", body))

		return rec.Code
	}

	if code := register(claudeCallback); code != http.StatusCreated {
		t.Errorf("claude.ai callback: expected 201, got %d", code)
	}

	if code := register("https://evil.example.com/callback"); code != http.StatusBadRequest {
		t.Errorf("foreign callback: expected 400, got %d", code)
	}

	// A client registered before the allowlist was set is refused at authorization.
	query := url.Values{
		"response_type": {"code"}, "client_id": {testClientID("my-client")},
		"redirect_uri":   {"https://client.example.com/callback"},
		"code_challenge": {"abc"}, "code_challenge_method": {"S256"},
	}
	rec := httptest.NewRecorder()
	h.HandleAuthorize(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth/authorize?"+query.Encode(), nil))

	if rec.Code != http.StatusBadRequest {
		t.Errorf("authorize with a foreign callback: expected 400, got %d", rec.Code)
	}
}
