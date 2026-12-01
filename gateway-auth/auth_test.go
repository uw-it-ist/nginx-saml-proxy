package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func checkRequest(mode string) *auth.CheckRequest {
	return &auth.CheckRequest{Attributes: &auth.AttributeContext{
		ContextExtensions: map[string]string{"mode": mode},
		Request: &auth.AttributeContext_Request{Http: &auth.AttributeContext_HttpRequest{
			Host: "barista-dev.s.uw.edu", Scheme: "https", Method: "POST", Path: "/reports/export?a=1&b=x%20y",
			Body: "do not replay this body", Headers: map[string]string{"cookie": "_saml_session=session",
				"x-saml-user": "attacker", "x-forwarded-user": "attacker", "authorization": "Bearer app-token",
				"ssl-client-subject-dn": "CN=toolop.cac.washington.edu"},
		}},
	}}
}

func headerValue(headers []*core.HeaderValueOption, name string) string {
	for _, h := range headers {
		if h.Header.Key == name {
			return h.Header.Value
		}
	}
	return ""
}

func TestDecisionsOverGRPC(t *testing.T) {
	const identity = `{"user":"alice","groups":["u_allowed","u_other"],"two_factor":true}`
	for _, tc := range []struct {
		name, mode, body string
		status, want     int
	}{
		{"authenticated", "saml", identity, 200, 200},
		{"optional identified", "optional", identity, 200, 200},
		{"guest identified", "guest", identity, 200, 200},
		{"login", "saml", "", 401, 302}, {"guest fallback", "guest", "", 401, 302},
		{"optional anonymous", "optional", "", 401, 200},
		{"wrong group", "saml", "", 403, 403}, {"optional denied", "optional", "", 403, 403},
		{"outage", "saml", "", 500, 503}, {"optional outage", "optional", "", 500, 503},
		{"malformed response", "saml", `{}`, 200, 503}, {"oversized response", "saml", strings.Repeat("x", 65537), 200, 503},
		{"redirect from helper", "saml", "", 302, 503}, {"legacy 204 is not success", "saml", "", 204, 503},
		{"header injection", "saml", `{"user":"a\r\nb","groups":[]}`, 200, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/status" || r.ContentLength != 0 {
					t.Errorf("status request: %s %s length=%d", r.Method, r.URL, r.ContentLength)
				}
				if r.Header.Get("Cookie") != "_saml_session=session" || r.Header.Get("Accept") != "application/json" {
					t.Error("missing session or JSON negotiation")
				}
				for _, h := range []string{"Authorization", "X-Saml-User", "X-Forwarded-User", "Ssl-Client-Subject-Dn"} {
					if r.Header.Get(h) != "" {
						t.Errorf("forwarded untrusted %s", h)
					}
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer helper.Close()
			adapter, err := newServer(helper.URL, "barista-dev.s.uw.edu", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			listener := bufconn.Listen(1024 * 1024)
			service := grpc.NewServer()
			auth.RegisterAuthorizationServer(service, adapter)
			go func() { _ = service.Serve(listener) }()
			defer service.Stop()
			conn, err := grpc.NewClient("passthrough:///adapter", grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			request := checkRequest(tc.mode)
			result, err := auth.NewAuthorizationClient(conn).Check(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == 200 {
				if result.Status.Code != 0 || result.GetOkResponse() == nil {
					t.Fatalf("unexpected denial: %v", result)
				}
				ok := result.GetOkResponse()
				for _, h := range ok.Headers {
					if h.AppendAction != core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
						t.Error("identity must overwrite")
					}
				}
				if tc.status == 401 {
					if len(ok.Headers) != 0 || !slices.Equal(ok.HeadersToRemove, identityHeaders) {
						t.Error("anonymous request retained identity")
					}
				} else {
					if headerValue(ok.Headers, "x-forwarded-user") != "alice" || headerValue(ok.Headers, "x-saml-user") != "alice" || headerValue(ok.Headers, "x-saml-groups") != "u_allowed:u_other" {
						t.Error("incorrect verified identity")
					}
					if !slices.Contains(ok.HeadersToRemove, "ssl-client-subject-dn") || slices.Contains(ok.HeadersToRemove, "x-saml-user") {
						t.Error("invalid removal list")
					}
				}
				if slices.Contains(ok.HeadersToRemove, "authorization") {
					t.Error("removed application token")
				}
			} else {
				denied := result.GetDeniedResponse()
				if result.Status.Code == 0 || int(denied.GetStatus().GetCode()) != tc.want {
					t.Fatalf("unexpected decision: %v", result)
				}
				if headerValue(denied.Headers, "cache-control") != "no-store" {
					t.Error("redirect/error may be cached")
				}
				if tc.want == 302 {
					location, err := url.Parse(headerValue(denied.Headers, "location"))
					if err != nil {
						t.Fatal(err)
					}
					wantPath := "/saml/login"
					if tc.mode == "guest" {
						wantPath = "/contact-us/guest"
					}
					if location.Host != "" || location.Path != wantPath || location.Query().Get("rd") != request.Attributes.Request.Http.Path {
						t.Errorf("unsafe or lossy redirect: %v", location)
					}
				}
			}
		})
	}
}

func TestPolicyAndRequestValidation(t *testing.T) {
	helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("invalid request reached helper") }))
	defer helper.Close()
	adapter, _ := newServer(helper.URL, "barista-dev.s.uw.edu", time.Second)
	for _, edit := range []func(*auth.CheckRequest){
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions = nil },
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions["mode"] = "public" },
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions["mode"] = "deny" },
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions["group"] = "a/../../status" },
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions["twoFactor"] = "yes" },
		func(r *auth.CheckRequest) { r.Attributes.ContextExtensions["typo"] = "true" },
		func(r *auth.CheckRequest) {
			r.Attributes.ContextExtensions["mode"] = "optional"
			r.Attributes.ContextExtensions["group"] = "u_admin"
		},
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Host = "evil.example" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Scheme = "http" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Path = "//evil.example" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Path = "/%2Fevil.example" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Path = "/%5Cevil.example" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Path = "/path%1fsegment" },
		func(r *auth.CheckRequest) { r.Attributes.Request.Http.Path = "https://evil.example" },
		func(r *auth.CheckRequest) { r.Attributes = nil },
	} {
		r := checkRequest("saml")
		edit(r)
		result, err := adapter.Check(context.Background(), r)
		if err != nil || result.Status.Code == 0 || result.GetDeniedResponse().Status.Code == 302 {
			t.Errorf("invalid input allowed or redirected: %v %v", result, err)
		}
	}
}

func TestGroupAndTwoFactor(t *testing.T) {
	for _, tc := range []struct {
		body         string
		status, want int
	}{
		{`{"user":"alice","groups":["u_allowed"],"two_factor":true}`, 200, 200},
		{`{"user":"alice","groups":["u_other"],"two_factor":true}`, 200, 403},
		{`{"user":"alice","groups":["u_allowed"],"two_factor":false}`, 200, 403},
		{"", 401, 302},
	} {
		helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/status/group/u_allowed/2fa" {
				t.Errorf("wrong policy URL: %s", r.URL)
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		adapter, _ := newServer(helper.URL, "barista-dev.s.uw.edu", time.Second)
		r := checkRequest("saml")
		r.Attributes.ContextExtensions["group"] = "u_allowed"
		r.Attributes.ContextExtensions["twoFactor"] = "true"
		result, _ := adapter.Check(context.Background(), r)
		if tc.want == 200 {
			if result.Status.Code != 0 {
				t.Fatal(result)
			}
		} else {
			if int(result.GetDeniedResponse().GetStatus().GetCode()) != tc.want {
				t.Fatal(result)
			}
			if tc.want == 302 && !strings.HasPrefix(headerValue(result.GetDeniedResponse().Headers, "location"), "/saml/2fa/?") {
				t.Error("2FA login was not requested")
			}
		}
		helper.Close()
	}
}

func TestTimeoutFailsClosed(t *testing.T) {
	helper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer helper.Close()
	adapter, _ := newServer(helper.URL, "barista-dev.s.uw.edu", 10*time.Millisecond)
	result, _ := adapter.Check(context.Background(), checkRequest("optional"))
	if result.GetDeniedResponse().GetStatus().GetCode() != 503 {
		t.Fatal(result)
	}
}

func TestConfiguration(t *testing.T) {
	for _, tc := range []struct{ origin, hosts string }{
		{"http://helper/status", "a.uw.edu"}, {"http://user:password@helper", "a.uw.edu"},
		{"http://helper?x=y", "a.uw.edu"}, {"http://helper", ""}, {"http://helper", "*.uw.edu"},
		{"http://helper", "a.uw.edu:443"},
	} {
		if _, err := newServer(tc.origin, tc.hosts, time.Second); err == nil {
			t.Errorf("accepted invalid config: %+v", tc)
		}
	}
}
