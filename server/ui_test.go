// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestUIDenyOnMissingApplicationGrant(t *testing.T) {

	tests := []struct {
		name              string
		bypassAppCapCheck bool
		expectedStatus    int
	}{
		{name: "No UI Application Capability", bypassAppCapCheck: false, expectedStatus: http.StatusForbidden},
		{name: "Has UI application Capability", bypassAppCapCheck: true, expectedStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &IDPServer{
				bypassAppCapCheck: tt.bypassAppCapCheck,
			}
			req := httptest.NewRequest("GET", "/", nil)
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

func TestValidateRedirectURI(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{
			name: "valid HTTPS URL",
			uri:  "https://example.com/callback",
			want: "",
		},
		{
			name: "valid HTTP URL",
			uri:  "http://localhost:3000/callback",
			want: "",
		},
		{
			name: "valid mobile app scheme",
			uri:  "myapp://auth/callback",
			want: "",
		},
		{
			name: "valid custom scheme with subdomain",
			uri:  "com.example.app://callback",
			want: "",
		},
		{
			name: "valid scheme with path and query",
			uri:  "myapp://auth/callback?state=123",
			want: "",
		},
		{
			name: "missing scheme",
			uri:  "example.com/callback",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "empty URI",
			uri:  "",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "invalid URI",
			uri:  "ht tp://invalid",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "HTTP URL missing host",
			uri:  "http:///callback",
			want: "HTTP and HTTPS URLs must have a host",
		},
		{
			name: "HTTPS URL missing host",
			uri:  "https:///callback",
			want: "HTTP and HTTPS URLs must have a host",
		},
		{
			name: "custom scheme without host is valid",
			uri:  "myapp:///callback",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := validateRedirectURI(tt.uri)
			if got != tt.want {
				t.Errorf("validateRedirectURI(%q) = %q, want %q", tt.uri, got, tt.want)
			}
		})
	}
}

func TestUserInterfaceCSRF(t *testing.T) {
	tests := []struct {
		name           string
		secFetchSite   string
		origin         string
		expectedStatus int
	}{
		{
			name:           "cross-site request blocked",
			secFetchSite:   "cross-site",
			origin:         "https://evil.example.com",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "same-origin request allowed",
			secFetchSite:   "same-origin",
			origin:         "https://idp.test.ts.net",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "same-site request allowed",
			secFetchSite:   "same-site",
			origin:         "https://idp.test.ts.net",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "no header allowed",
			secFetchSite:   "",
			origin:         "",
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &IDPServer{
				serverURL:         "https://idp.test.ts.net",
				bypassAppCapCheck: true,
			}
			req := httptest.NewRequest("POST", "/new", nil)
			if tt.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

// TestDeleteClientRevokesTokens tests that deleting a client, from either the
// admin UI or the clients API, invalidates its authorization codes, access
// tokens and refresh tokens (RFC 7592 section 2.3).
func TestDeleteClientRevokesTokens(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		path         string
		body         string
		storeFails   bool // the clients file can't be written, so the client is kept
		expectStatus int
	}{
		{
			name:         "admin UI",
			method:       "POST",
			path:         "/edit/test-client",
			body:         "action=delete",
			expectStatus: http.StatusSeeOther,
		},
		{
			name:         "clients API",
			method:       "DELETE",
			path:         "/clients/test-client",
			expectStatus: http.StatusNoContent,
		},
		{
			name:         "admin UI failing to delete keeps tokens",
			method:       "POST",
			path:         "/edit/test-client",
			body:         "action=delete",
			storeFails:   true,
			expectStatus: http.StatusOK, // the form is shown again with an error
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := newTestWhoIsClient(t, &apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					ID:   1,
					Name: "node1.example.ts.net",
					User: tailcfg.UserID(1),
				},
				UserProfile: &tailcfg.UserProfile{
					LoginName:   "user@example.com",
					DisplayName: "Test User",
				},
			}, false)
			srv := setupTestServer(t, lc)
			srv.bypassAppCapCheck = true
			for _, id := range []string{"test-client", "other-client"} {
				srv.funnelClients[id] = &FunnelClient{
					ID:           id,
					Secret:       "test-secret",
					RedirectURIs: []string{"https://rp.example.com/callback"},
				}
			}

			do := func(method, path, body, bearer string) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				req.RemoteAddr = "127.0.0.1:12345"
				req.Header.Set("Accept", "application/json")
				if body != "" {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if bearer != "" {
					req.Header.Set("Authorization", "Bearer "+bearer)
				}
				rr := httptest.NewRecorder()
				srv.ServeHTTP(rr, req)
				return rr
			}
			getCode := func(clientID string) string {
				t.Helper()
				rr := do("GET", "/authorize?"+url.Values{
					"client_id":    {clientID},
					"redirect_uri": {"https://rp.example.com/callback"},
				}.Encode(), "", "")
				u, err := url.Parse(rr.Header().Get("Location"))
				if err != nil || u.Query().Get("code") == "" {
					t.Fatalf("authorize: expected code in redirect, got %d: %s", rr.Code, rr.Body.String())
				}
				return u.Query().Get("code")
			}
			postToken := func(clientID, grantType, param, value string) *httptest.ResponseRecorder {
				t.Helper()
				return do("POST", "/token", url.Values{
					"grant_type":    {grantType},
					param:           {value},
					"redirect_uri":  {"https://rp.example.com/callback"},
					"client_id":     {clientID},
					"client_secret": {"test-secret"},
				}.Encode(), "")
			}
			getTokens := func(clientID string) (resp oidcTokenResponse) {
				t.Helper()
				rr := postToken(clientID, "authorization_code", "code", getCode(clientID))
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || resp.AccessToken == "" || resp.RefreshToken == "" {
					t.Fatalf("token: expected tokens, got %d: %s", rr.Code, rr.Body.String())
				}
				return resp
			}
			// checkClient checks whether everything issued to clientID works.
			checkClient := func(clientID string, tokens oidcTokenResponse, code string, expectValid bool) {
				t.Helper()
				expectUserInfo, expectToken := http.StatusOK, http.StatusOK
				if !expectValid {
					expectUserInfo, expectToken = http.StatusUnauthorized, http.StatusBadRequest
				}

				if rr := do("GET", "/userinfo", "", tokens.AccessToken); rr.Code != expectUserInfo {
					t.Errorf("%s: userinfo: expected status %d, got %d", clientID, expectUserInfo, rr.Code)
				}

				rr := do("POST", "/introspect", url.Values{"token": {tokens.AccessToken}}.Encode(), "")
				var introspection struct {
					Active bool `json:"active"`
				}
				if err := json.Unmarshal(rr.Body.Bytes(), &introspection); err != nil {
					t.Fatalf("%s: introspect: failed to unmarshal response: %v", clientID, err)
				}
				if introspection.Active != expectValid {
					t.Errorf("%s: introspect: expected active %v, got %v", clientID, expectValid, introspection.Active)
				}

				for _, rr := range []*httptest.ResponseRecorder{
					postToken(clientID, "refresh_token", "refresh_token", tokens.RefreshToken),
					postToken(clientID, "authorization_code", "code", code),
				} {
					if rr.Code != expectToken {
						t.Errorf("%s: token: expected status %d, got %d", clientID, expectToken, rr.Code)
					}
					if !expectValid {
						var errResp httpErrorResponse
						if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
							t.Fatalf("%s: token: failed to unmarshal response: %v", clientID, err)
						}
						if errResp.Error != ecInvalidGrant {
							t.Errorf("%s: token: expected error code %q, got %q", clientID, ecInvalidGrant, errResp.Error)
						}
					}
				}
			}

			tokens, code := getTokens("test-client"), getCode("test-client")
			otherTokens, otherCode := getTokens("other-client"), getCode("other-client")

			if tt.storeFails {
				srv.stateDir = filepath.Join(t.TempDir(), "missing")
			}
			if rr := do(tt.method, tt.path, tt.body, ""); rr.Code != tt.expectStatus {
				t.Fatalf("delete: expected status %d, got %d: %s", tt.expectStatus, rr.Code, rr.Body.String())
			}

			checkClient("test-client", tokens, code, tt.storeFails)
			checkClient("other-client", otherTokens, otherCode, true)
		})
	}
}
