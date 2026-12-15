/*
Copyright 2026 The kube-rbac-proxy Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package authz

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func newFixConfig(path string, rewrites SubjectAccessReviewRewrites) *Config {
	return &Config{
		Endpoints: []Endpoint{
			{
				Path: path,
				Mappings: []EndpointMapping{
					{
						Methods: []string{"GET"},
						Resources: []EndpointResourceRule{
							{
								Rewrites: rewrites,
								ResourceAttributes: ResourceAttributes{
									Verb:     "get",
									Resource: "jobs",
								},
							},
						},
					},
				},
			},
		},
	}
}

// TestFormat2PatternNormalization verifies that patterns with trailing
// slashes or non-canonical forms are normalized with path.Clean so they
// match cleaned request paths (RHAI-22816).
func TestFormat2PatternNormalization(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		request string
		want    bool
	}{
		{"exact match", "/api/v1/jobs", "/api/v1/jobs", true},
		{"trailing slash pattern matches clean path", "/api/v1/jobs/", "/api/v1/jobs", true},
		{"trailing slash pattern matches trailing slash request", "/api/v1/jobs/", "/api/v1/jobs/", true},
		{"double-slash pattern normalized", "/api//v1/jobs", "/api/v1/jobs", true},
		{"no match different path", "/api/v1/jobs", "/api/v1/users", false},
		{"wildcard segment", "/api/*/jobs", "/api/v1/jobs", true},
		{"named capture", "/api/{version}/jobs", "/api/v1/jobs", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Endpoints: []Endpoint{{Path: tc.pattern}},
			}
			cfg.PrepareEndpoints()
			got := MatchEndpoint(tc.request, cfg.Endpoints[0])
			if got != tc.want {
				t.Fatalf("MatchEndpoint(%q, pattern=%q) = %v, want %v", tc.request, tc.pattern, got, tc.want)
			}
		})
	}
}

// TestFormat2RejectDuplicateHeaderRewrites verifies that repeated rewrite
// headers are rejected rather than silently authorizing against only the
// first value (RHAI-22816).
func TestFormat2RejectDuplicateHeaderRewrites(t *testing.T) {
	cfg := newFixConfig("/api/v1/jobs", SubjectAccessReviewRewrites{
		ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-User"},
	})
	cfg.PrepareEndpoints()

	tests := []struct {
		name    string
		headers []string
		wantErr bool
	}{
		{"single value accepted", []string{"alice"}, false},
		{"duplicate values rejected", []string{"alice", "bob"}, true},
		{"missing header rejected", nil, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/v1/jobs", nil)
			for _, v := range tc.headers {
				req.Header.Add("X-User", v)
			}
			_, _, err := EndpointAttributesFromRequest(testUser("test"), req, cfg)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr && len(tc.headers) > 1 && !strings.Contains(err.Error(), "repeated") {
				t.Errorf("expected 'repeated' in error, got: %v", err)
			}
		})
	}
}

// TestFormat2RejectDuplicateQueryRewrites verifies that repeated rewrite
// query parameters are rejected.
func TestFormat2RejectDuplicateQueryRewrites(t *testing.T) {
	cfg := newFixConfig("/api/v1/jobs", SubjectAccessReviewRewrites{
		ByQueryParameter: &QueryParameterRewriteConfig{Name: "user"},
	})
	cfg.PrepareEndpoints()

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"single value accepted", "/api/v1/jobs?user=alice", false},
		{"duplicate values rejected", "/api/v1/jobs?user=alice&user=bob", true},
		{"missing param rejected", "/api/v1/jobs", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.url, nil)
			_, _, err := EndpointAttributesFromRequest(testUser("test"), req, cfg)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr && strings.Contains(tc.url, "&") && !strings.Contains(err.Error(), "repeated") {
				t.Errorf("expected 'repeated' in error, got: %v", err)
			}
		})
	}
}
