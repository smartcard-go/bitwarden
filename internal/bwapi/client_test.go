package bwapi

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewClientEnforcesTLS12(t *testing.T) {
	ep, err := ResolveEndpoints("", "us")
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(ep)
	tr, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.httpClient.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("client transport must clone http.DefaultTransport instead of reusing it directly")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion >= TLS 1.2 (%d), got %+v", tls.VersionTLS12, tr.TLSClientConfig)
	}
}

func TestClientRevisionDateParsing(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    string
		wantErr bool
		wantAPI bool
	}{
		{name: "unix_ms", status: http.StatusOK, body: `1734180000000`, want: "1734180000000"},
		{name: "iso_string", status: http.StatusOK, body: `"2026-12-14T12:00:00Z"`, want: "2026-12-14T12:00:00Z"},
		{name: "null", status: http.StatusOK, body: `null`, want: ""},
		{name: "empty", status: http.StatusOK, body: ``, want: ""},
		{name: "http_404", status: http.StatusNotFound, body: `{"message":"not found"}`, wantErr: true, wantAPI: true},
		{name: "malformed", status: http.StatusOK, body: `{"bad":1}`, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/accounts/revision-date" {
					http.NotFound(w, r)
					return
				}
				if got := r.Header.Get("Authorization"); got != "Bearer tok-1" {
					t.Errorf("Authorization = %q, want Bearer tok-1", got)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer hs.Close()

			ep, err := ResolveEndpointsWithOptions(hs.URL, "", EndpointOptions{AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			c := NewClient(ep, WithHTTPClient(hs.Client()))
			got, err := c.RevisionDate(t.Context(), "tok-1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				if tc.wantAPI {
					if apiErr, ok := errors.AsType[*APIError](err); !ok || apiErr.StatusCode != tc.status {
						t.Fatalf("expected APIError(%d), got %T (%v)", tc.status, err, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("RevisionDate error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("RevisionDate = %q, want %q", got, tc.want)
			}
		})
	}
}
