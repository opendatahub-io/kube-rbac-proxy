/*
Copyright 2026 the kube-rbac-proxy maintainers. All rights reserved.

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
	"strings"
	"testing"
)

const testJWT = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleTEyMzQ1NiJ9.eyJpc3MiOiJrdWJlcm5ldGVzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

func TestSanitizeArgsRedactsCompactTokenReview(t *testing.T) {
	in := []interface{}{"body", `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"` + testJWT + `"}}`}
	got := sanitizeArgs(in)
	s := got[1].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in compact TokenReview: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
	// The rest of the body must survive masking.
	if !strings.Contains(s, `"kind":"TokenReview"`) {
		t.Errorf("TokenReview body lost during masking: %s", s)
	}
}

func TestSanitizeArgsRedactsIndentedTokenReview(t *testing.T) {
	in := []interface{}{`{
  "kind": "TokenReview",
  "spec": {
    "token": "` + testJWT + `"
  }
}`}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in indented TokenReview: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
}

func TestSanitizeArgsRedactsTokenInPlainErrorString(t *testing.T) {
	in := []interface{}{"unable to authenticate: token rejected " + testJWT}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in plain error string: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
}

func TestSanitizeArgsRedactsTokenInGoStructFormat(t *testing.T) {
	in := []interface{}{`TokenReview{Spec:TokenReviewSpec{Token:"` + testJWT + `"}}`}
	got := sanitizeArgs(in)
	if strings.Contains(got[0].(string), testJWT) {
		t.Errorf("token not masked in struct format: %s", got[0].(string))
	}
}

func TestSanitizeArgsRedactsTokenInEmbeddedJSON(t *testing.T) {
	in := []interface{}{"failed request body: {\"kind\":\"TokenReview\",\"spec\":{\"token\":\"" + testJWT + "\"}} and some context"}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in embedded JSON: %s", s)
	}
	if !strings.Contains(s, "and some context") {
		t.Errorf("embedded JSON masking lost surrounding context: %s", s)
	}
}

func TestSanitizeArgsLeavesNonTokenContentUntouched(t *testing.T) {
	plain := "GET /api/v1/namespaces default 200"
	got := sanitizeArgs([]interface{}{"body", plain})
	if got[1].(string) != plain {
		t.Errorf("plain string modified: %s", got[1].(string))
	}
}

func TestSanitizeArgsSkipsNonStringValues(t *testing.T) {
	num := 42
	got := sanitizeArgs([]interface{}{num, nil})
	if got[0] != 42 || got[1] != nil {
		t.Errorf("non-string values modified: %v", got)
	}
}

func TestSanitizingFilterMethodsShareSanitization(t *testing.T) {
	sf := &SanitizingFilter{}
	tokenArg := "auth error " + testJWT

	filtered := sf.Filter([]interface{}{tokenArg})
	if strings.Contains(filtered[0].(string), testJWT) {
		t.Error("Filter did not mask token")
	}

	format, filteredF := sf.FilterF("%v", []interface{}{tokenArg})
	if format != "%v" || strings.Contains(filteredF[0].(string), testJWT) {
		t.Error("FilterF did not mask token")
	}

	msg, filteredS := sf.FilterS("auth failed", []interface{}{"token", tokenArg})
	if msg != "auth failed" || strings.Contains(filteredS[1].(string), testJWT) {
		t.Error("FilterS did not mask token")
	}
}

func TestRedactTokensMasksAllOccurrences(t *testing.T) {
	in := "first " + testJWT + " middle " + testJWT + " end"
	got := redactTokens(in)
	if strings.Contains(got, "eyJ") {
		t.Errorf("unmasked JWT remains: %s", got)
	}
	if got != "first "+maskedToken+" middle "+maskedToken+" end" {
		t.Errorf("unexpected redaction result: %s", got)
	}
}
