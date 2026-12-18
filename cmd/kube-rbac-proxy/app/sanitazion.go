/*
Copyright 2024 the kube-rbac-proxy maintainers. All rights reserved.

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

package app

import (
	"encoding/json"
	"regexp"
	"strings"

	v1 "k8s.io/api/authentication/v1"
)

// tokenReviewRE matches a TokenReview kind marker in JSON, tolerant of
// whitespace between tokens ("kind":"TokenReview", "kind": "TokenReview",
// indented serialization).
var tokenReviewRE = regexp.MustCompile(`"kind"\s*:\s*"TokenReview"`)

// jwtRE matches token-shaped values (signed JWTs: three dot-separated
// base64url segments) regardless of the surrounding serialization. JWT
// headers always start with {"alg":... which encodes to "eyJ...".
var jwtRE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)

const maskedToken = "<masked>"

// SanitizingFilter implements the LogFilter interface from klog with custom functions to detect and mask tokens.
type SanitizingFilter struct{}

// Filter is the filter function for non-formatting logging functions of klog.
func (sf *SanitizingFilter) Filter(args []interface{}) []interface{} {
	return sanitizeArgs(args)
}

// FilterF is the filter function for formatting logging functions of klog.
func (sf *SanitizingFilter) FilterF(format string, args []interface{}) (string, []interface{}) {
	return format, sanitizeArgs(args)
}

// FilterS is the filter function for structured logging functions of klog.
func (sf *SanitizingFilter) FilterS(msg string, keysAndValues []interface{}) (string, []interface{}) {
	return msg, sanitizeArgs(keysAndValues)
}

// sanitizeArgs redacts token-shaped values from every string argument,
// regardless of how the surrounding content is serialized. Detection is
// decoupled from client-go's serialization and call shapes: a JWT anywhere in
// a logged string is masked, and a TokenReview body (compact or indented) is
// re-serialized with its token field masked.
func sanitizeArgs(args []interface{}) []interface{} {
	for i, v := range args {
		str, ok := v.(string)
		if !ok {
			continue
		}
		if tokenReviewRE.MatchString(str) {
			if masked, err := maskTokenInLog(str); err == nil {
				args[i] = masked
				continue
			}
		}
		args[i] = redactTokens(str)
	}
	return args
}

// redactTokens masks token-shaped values (signed JWTs) found anywhere in the
// string, including inside indented JSON, error strings, and Go struct
// renderings.
func redactTokens(s string) string {
	return jwtRE.ReplaceAllString(s, maskedToken)
}

func maskTokenInLog(logStr string) (string, error) {
	var tokenReview v1.TokenReview
	if err := json.Unmarshal([]byte(logStr), &tokenReview); err != nil {
		// Not a standalone TokenReview body (e.g. embedded in a larger
		// message): fall back to shape-based redaction so the token is
		// masked precisely instead of blanket-suppressing the log line.
		return redactTokens(logStr), nil
	}

	if tokenReview.Spec.Token != "" {
		tokenReview.Spec.Token = maskedToken
	}

	var buf strings.Builder
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(tokenReview); err != nil {
		return "", err
	}
	return buf.String(), nil
}
