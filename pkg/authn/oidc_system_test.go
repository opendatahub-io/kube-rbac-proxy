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

package authn

import (
	"strings"
	"testing"
)

func TestValidateOIDCIdentities(t *testing.T) {
	tests := []struct {
		name         string
		user         string
		groups       []string
		userPrefix   string
		groupsPrefix string
		wantErr      bool
		errContains  string
	}{
		{
			name:         "normal user, no prefix",
			user:         "alice@example.com",
			groups:       []string{"devs"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      false,
		},
		{
			name:         "system: username, no prefix, rejected",
			user:         "system:admin",
			groups:       []string{"users"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "starts with",
		},
		{
			name:         "system: username, with prefix, allowed",
			user:         "oidc:system:admin",
			groups:       []string{"users"},
			userPrefix:   "oidc:",
			groupsPrefix: "",
			wantErr:      false,
		},
		{
			name:         "system: group, no prefix, rejected",
			user:         "alice@example.com",
			groups:       []string{"system:masters"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "starts with",
		},
		{
			name:         "system: group, with prefix, allowed",
			user:         "alice@example.com",
			groups:       []string{"oidc:system:masters"},
			userPrefix:   "",
			groupsPrefix: "oidc:",
			wantErr:      false,
		},
		{
			name:         "mixed groups, one system:, no prefix, rejected",
			user:         "bob@example.com",
			groups:       []string{"devs", "system:authenticated"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "system:authenticated",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOIDCIdentities(tc.user, tc.groups, tc.userPrefix, tc.groupsPrefix)
			if tc.wantErr && err == nil {
				t.Errorf("expected error containing %q, got nil", tc.errContains)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("error should contain %q, got: %v", tc.errContains, err)
			}
		})
	}
}
