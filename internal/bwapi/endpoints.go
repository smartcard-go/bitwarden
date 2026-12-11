// Package bwapi implements the Bitwarden Identity and Vault HTTP REST client
// using Go 1.27 generic methods and encoding/json/v2.
package bwapi

import (
	"fmt"
	"net/url"
	"strings"
)

// Endpoints holds the resolved Bitwarden service base URLs and WebAuthn Relying
// Party metadata for either Cloud (US/EU) or self-hosted / Vaultwarden servers.
type Endpoints struct {
	Vault    string
	Identity string
	API      string
	Origin   string
	RPID     string
}

// EndpointOptions controls optional validation overrides for ResolveEndpointsWithOptions.
type EndpointOptions struct {
	AllowInsecureHTTP bool
}

// ResolveEndpoints resolves Bitwarden service endpoints from an explicit serverURL
// or cloud region ("us" or "eu"), requiring HTTPS for non-loopback servers.
func ResolveEndpoints(serverURL, region string) (Endpoints, error) {
	return ResolveEndpointsWithOptions(serverURL, region, EndpointOptions{})
}

// ResolveEndpointsWithOptions resolves Bitwarden service endpoints with explicit options.
func ResolveEndpointsWithOptions(serverURL, region string, opts EndpointOptions) (Endpoints, error) {
	raw := strings.TrimSpace(serverURL)
	if raw == "" {
		switch strings.ToLower(strings.TrimSpace(region)) {
		case "", "us":
			return usCloudEndpoints(), nil
		case "eu":
			return euCloudEndpoints(), nil
		default:
			return Endpoints{}, fmt.Errorf("bwapi: unknown region %q (want us or eu)", region)
		}
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Endpoints{}, fmt.Errorf("bwapi: invalid server URL %q: %w", serverURL, err)
	}
	if u.Host == "" {
		return Endpoints{}, fmt.Errorf("bwapi: server URL %q missing host", serverURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !isLoopbackHTTP(scheme, u.Hostname()) && !(opts.AllowInsecureHTTP && scheme == "http") {
		return Endpoints{}, fmt.Errorf("bwapi: insecure scheme %q for non-local host %q (https required)", scheme, u.Hostname())
	}

	host := strings.ToLower(u.Hostname())
	if host == "vault.bitwarden.com" || host == "bitwarden.com" {
		return usCloudEndpoints(), nil
	}
	if host == "vault.bitwarden.eu" || host == "bitwarden.eu" {
		return euCloudEndpoints(), nil
	}

	base := strings.TrimRight(u.Scheme+"://"+u.Host+strings.TrimRight(u.Path, "/"), "/")
	origin := u.Scheme + "://" + u.Host
	return Endpoints{
		Vault:    base,
		Identity: base + "/identity",
		API:      base + "/api",
		Origin:   origin,
		RPID:     u.Hostname(),
	}, nil
}

func isLoopbackHTTP(scheme, host string) bool {
	if scheme != "http" {
		return false
	}
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func usCloudEndpoints() Endpoints {
	return Endpoints{
		Vault:    "https://vault.bitwarden.com",
		Identity: "https://identity.bitwarden.com",
		API:      "https://api.bitwarden.com",
		Origin:   "https://vault.bitwarden.com",
		RPID:     "vault.bitwarden.com",
	}
}

func euCloudEndpoints() Endpoints {
	return Endpoints{
		Vault:    "https://vault.bitwarden.eu",
		Identity: "https://identity.bitwarden.eu",
		API:      "https://api.bitwarden.eu",
		Origin:   "https://vault.bitwarden.eu",
		RPID:     "vault.bitwarden.eu",
	}
}
