package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpc "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

// These headers carry identity asserted by a trusted proxy, never by a client.
// Keep this list in sync with the chart and Flux public-route filters.
var identityHeaders = []string{
	"x-saml-user", "x-saml-groups", "x-saml-2fa", "x-forwarded-user", "x-forwarded-groups",
	"x-ssl-client-cn", "x-ssl-client-dn", "ssl-client-subject-dn", "ssl-client-issuer-dn",
	"ssl-client-cert", "ssl-client-verify", "x-forwarded-client-cert",
	"x-authorization-level", "x-authorization-group",
}

var groupName = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,256}$`)

type server struct {
	auth.UnimplementedAuthorizationServer
	baseURL string
	hosts   map[string]bool
	client  *http.Client
}

func newServer(baseURL, allowedHosts string, timeout time.Duration) (*server, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("SAML_STATUS_URL must be an http(s) service origin without credentials, path, query or fragment")
	}
	if timeout <= 0 || timeout > 10*time.Second {
		return nil, fmt.Errorf("SAML_TIMEOUT must be greater than zero and at most 10s")
	}
	hosts := map[string]bool{}
	for _, item := range strings.Split(allowedHosts, ",") {
		host := strings.ToLower(strings.TrimSpace(item))
		if host == "" || strings.ContainsAny(host, ":/\\@?# \t\r\n*") {
			return nil, fmt.Errorf("ALLOWED_HOSTS must contain explicit DNS hostnames")
		}
		hosts[host] = true
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // Never send session cookies through an ambient HTTP_PROXY.
	transport.MaxIdleConnsPerHost = 100
	return &server{baseURL: strings.TrimSuffix(baseURL, "/"), hosts: hosts, client: &http.Client{
		Timeout: timeout, Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func header(name, value string) *core.HeaderValueOption {
	return &core.HeaderValueOption{Header: &core.HeaderValue{Key: name, Value: value},
		AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}
}

func deny(status int, location string) *auth.CheckResponse {
	response := &auth.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)},
		Headers: []*core.HeaderValueOption{header("cache-control", "no-store")}}
	if location != "" {
		response.Headers = append(response.Headers, header("location", location))
	}
	return &auth.CheckResponse{Status: &rpc.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &auth.CheckResponse_DeniedResponse{DeniedResponse: response}}
}

func allow(values map[string]string) *auth.CheckResponse {
	response := &auth.OkHttpResponse{}
	for _, name := range identityHeaders {
		if value, exists := values[name]; exists {
			response.Headers = append(response.Headers, header(name, value))
		} else {
			response.HeadersToRemove = append(response.HeadersToRemove, name)
		}
	}
	return &auth.CheckResponse{Status: &rpc.Status{Code: int32(codes.OK)},
		HttpResponse: &auth.CheckResponse_OkResponse{OkResponse: response}}
}

func safeValue(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *server) Check(ctx context.Context, request *auth.CheckRequest) (*auth.CheckResponse, error) {
	httpRequest := request.GetAttributes().GetRequest().GetHttp()
	policy := request.GetAttributes().GetContextExtensions()
	mode, group, twoFactor := policy["mode"], policy["group"], policy["twoFactor"]
	// ListenerSet default: a route without its own explicit policy stays closed.
	if mode == "deny" {
		return deny(403, ""), nil
	}
	for key := range policy {
		if key != "mode" && key != "group" && key != "twoFactor" {
			return deny(403, ""), nil
		}
	}
	if httpRequest == nil || !slices.Contains([]string{"saml", "optional", "guest"}, mode) ||
		(group != "" && !groupName.MatchString(group)) ||
		(twoFactor != "" && twoFactor != "false" && twoFactor != "true") ||
		(mode != "saml" && (group != "" || twoFactor == "true")) {
		return deny(403, ""), nil
	}
	host := strings.ToLower(strings.TrimSuffix(httpRequest.Host, ":443"))
	if !s.hosts[host] || httpRequest.Scheme != "https" {
		return deny(403, ""), nil
	}
	path := httpRequest.Path
	u, err := url.ParseRequestURI(path)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(path, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\x00") ||
		strings.Contains(path, "#") || !safeValue(path) || !safeValue(u.Path) {
		return deny(400, ""), nil
	}
	statusPath := "/status"
	if group != "" {
		statusPath += "/group/" + url.PathEscape(group)
	}
	if twoFactor == "true" {
		statusPath += "/2fa"
	}
	// Always GET the fixed status endpoint. Never replay the original method/body.
	statusRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+statusPath, nil)
	if err != nil {
		return deny(503, ""), nil
	}
	statusRequest.Header.Set("Accept", "application/json")
	for name, value := range httpRequest.Headers {
		if strings.EqualFold(name, "cookie") {
			statusRequest.Header.Add("Cookie", value)
		}
	}
	response, err := s.client.Do(statusRequest)
	if err != nil {
		return deny(503, ""), nil
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		if mode == "optional" {
			return allow(nil), nil
		}
		login := "/saml/login"
		if twoFactor == "true" {
			login = "/saml/2fa/"
		}
		if mode == "guest" {
			login = "/contact-us/guest"
		}
		return deny(302, login+"?"+url.Values{"rd": []string{path}}.Encode()), nil
	case http.StatusForbidden:
		return deny(403, ""), nil
	case http.StatusOK:
		// Bound the response before decoding; a broken helper must not exhaust memory.
		data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
		if err != nil || len(data) > 65536 {
			return deny(503, ""), nil
		}
		var identity struct {
			User      string   `json:"user"`
			Groups    []string `json:"groups"`
			TwoFactor *bool    `json:"two_factor"`
		}
		if json.Unmarshal(data, &identity) != nil || identity.User == "" || !safeValue(identity.User) {
			return deny(503, ""), nil
		}
		// The existing helper may report null for sessions without a 2FA assertion.
		has2FA := identity.TwoFactor != nil && *identity.TwoFactor
		for _, memberGroup := range identity.Groups {
			if !groupName.MatchString(memberGroup) {
				return deny(503, ""), nil
			}
		}
		if (group != "" && !slices.Contains(identity.Groups, group)) || (twoFactor == "true" && !has2FA) {
			return deny(403, ""), nil
		}
		groups := strings.Join(identity.Groups, ":")
		return allow(map[string]string{
			"x-saml-user": identity.User, "x-saml-groups": groups, "x-saml-2fa": strconv.FormatBool(has2FA),
			"x-forwarded-user": identity.User, "x-forwarded-groups": groups,
		}), nil
	default:
		return deny(503, ""), nil
	}
}
