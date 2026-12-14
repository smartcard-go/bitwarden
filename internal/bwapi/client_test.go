package bwapi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestNewClientEnforcesTLS13WithPQC(t *testing.T) {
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
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS MinVersion == TLS 1.3 (%d), got %+v", tls.VersionTLS13, tr.TLSClientConfig)
	}
	for _, wantCurve := range []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	} {
		if !slices.Contains(tr.TLSClientConfig.CurvePreferences, wantCurve) {
			t.Fatalf("CurvePreferences = %v, missing PQC algorithm %v", tr.TLSClientConfig.CurvePreferences, wantCurve)
		}
	}
}

func TestClientTLS13PQCHandshake(t *testing.T) {
	cases := []struct {
		name      string
		serverTLS func() *tls.Config
		wantErr   bool
		wantCurve tls.CurveID
	}{
		{
			name: "rejects_tls12",
			serverTLS: func() *tls.Config {
				return &tls.Config{MaxVersion: tls.VersionTLS12}
			},
			wantErr: true,
		},
		{
			name: "negotiates_x25519_mlkem768",
			serverTLS: func() *tls.Config {
				return &tls.Config{MinVersion: tls.VersionTLS13}
			},
			wantCurve: tls.X25519MLKEM768,
		},
		{
			name: "negotiates_secp384r1_mlkem1024",
			serverTLS: func() *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
				}
			},
			wantCurve: tls.SecP384r1MLKEM1024,
		},
		{
			name: "negotiates_mlkem1024",
			serverTLS: func() *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.MLKEM1024},
				}
			},
			wantCurve: tls.MLKEM1024,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu       sync.Mutex
				gotState tls.ConnectionState
			)
			hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil {
					mu.Lock()
					gotState = *r.TLS
					mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`"2026-12-14T12:00:00Z"`))
			}))
			hs.TLS = tc.serverTLS()
			hs.StartTLS()
			defer hs.Close()

			ep, err := ResolveEndpoints(hs.URL, "")
			if err != nil {
				t.Fatal(err)
			}

			baseClient := NewClient(ep)
			tr := baseClient.httpClient.Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
			pool := x509.NewCertPool()
			pool.AddCert(hs.Certificate())
			tr.TLSClientConfig.RootCAs = pool

			client := NewClient(ep, WithHTTPClient(&http.Client{Transport: tr}))
			got, err := client.RevisionDate(t.Context(), "tok-tls")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected TLS 1.2 handshake rejection, got success (%q)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("RevisionDate error: %v", err)
			}
			if got != "2026-12-14T12:00:00Z" {
				t.Fatalf("RevisionDate = %q", got)
			}

			mu.Lock()
			st := gotState
			mu.Unlock()
			if st.Version != tls.VersionTLS13 {
				t.Fatalf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", st.Version, tls.VersionTLS13)
			}
			if st.CurveID != tc.wantCurve {
				t.Fatalf("negotiated CurveID = %v, want %v", st.CurveID, tc.wantCurve)
			}
		})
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
