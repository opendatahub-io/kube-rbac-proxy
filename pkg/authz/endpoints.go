/*
Copyright 2022 the kube-rbac-proxy maintainers. All rights reserved.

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

// Authorization config supports Format1 (top-level rewrites and resourceAttributes) and
// Format2 (path-scoped endpoints with per-method resource rules). This file implements
// Format2 matching and attribute construction; Format1 is handled in pkg/proxy.
//
// Format1 example (YAML under authorization:):
//
//	authorization:
//	  rewrites:
//	    byQueryParameter:
//	      name: "namespace"
//	  resourceAttributes:
//	    apiVersion: v1
//	    resource: namespace
//	    subresource: metrics
//	    namespace: "{{ .Value }}"
//
// Format2 example (wildcard segment):
//
//	authorization:
//	  endpoints:
//	    - path: /api/v1/evaluations/jobs/*/events
//	      mappings:
//	        - methods: [post]
//	          resources:
//	            - rewrites:
//	                byHttpHeader:
//	                  name: X-Tenant
//	              resourceAttributes:
//	                namespace: "{{.FromHeader}}"
//	                apiGroup: trustyai.opendatahub.io
//	                resource: status-events
//	                verb: create
//
// Format2 example (named path capture):
//
// Named captures use {name} segments. Captured values are available in templates
// via .PathParams, accessed with the standard Go text/template "index" function:
//
//	{{ index .PathParams "tenant" }}
//
// See https://pkg.go.dev/text/template for the full template syntax reference.
//
//	authorization:
//	  endpoints:
//	    - path: /api/v1/tenants/{tenant}/events
//	      mappings:
//	        - methods: [post]
//	          resources:
//	            - resourceAttributes:
//	                namespace: '{{ index .PathParams "tenant" }}'
//	                apiGroup: trustyai.opendatahub.io
//	                resource: status-events
//	                verb: create
//
// A single config may include both Format1 and Format2; see EndpointAttributesFromRequest
// and pkg/proxy for how requests choose between them.

package authz

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"path"
	"reflect"
	"strings"
	"text/template"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

// ErrEndpointMethodNotAllowed is returned by EndpointAttributesFromRequest when the request
// path matches a Format2 endpoint but no mapping lists the request's HTTP method. Callers
// (e.g. filters.WithAuthorization) may map this to HTTP 403 Forbidden.
var ErrEndpointMethodNotAllowed = errors.New("HTTP method not allowed for matched authorization endpoint")

// Endpoint describes path-scoped SAR mappings (Format2). Path segments may contain
// named captures in the form {name}; captured values are available to templates
// through .PathParams. The legacy * segment remains supported as a match-only
// placeholder and is not exposed to templates.
type Endpoint struct {
	Path      string            `json:"path,omitempty"`
	Mappings  []EndpointMapping `json:"mappings,omitempty"`
	PathParts []string          `json:"-"`
}

// EndpointMapping selects resource rules by HTTP method.
type EndpointMapping struct {
	Methods   []string               `json:"methods,omitempty"`
	Resources []EndpointResourceRule `json:"resources,omitempty"`
}

// EndpointResourceRule is one SAR to evaluate for a matched request.
type EndpointResourceRule struct {
	Rewrites           SubjectAccessReviewRewrites `json:"rewrites,omitempty"`
	ResourceAttributes ResourceAttributes          `json:"resourceAttributes,omitempty"`
}

// TemplateData is passed to text/template when expanding resourceAttributes in Format2 endpoint rules.
// PathParams contains values captured by named endpoint path segments. Value remains
// compatible with header and query rewrites and is intentionally not populated from paths.
type TemplateData struct {
	Value           string
	FromHeader      string
	FromQueryString string
	FromMethod      string
	PathParams      map[string]string
}

// PrepareEndpoints must be called exactly once after building or unmarshaling a Config and
// before any Format2 endpoint matching. It populates Endpoint.PathParts from Endpoint.Path
// (via prepareEndpointPatterns) so matchEndpoint can run without splitting paths per request.
// The main binary calls this from Complete after parseAuthorizationConfigFile; tests and any
// library user that constructs Config with non-empty Endpoints must call it too. Omitting
// PrepareEndpoints leaves PathParts nil and endpoint patterns never match.
func (cfg *Config) PrepareEndpoints() {
	cfg.prepareEndpointPatterns()
}

// prepareEndpointPatterns sets PathParts for each entry in cfg.Endpoints. It exists only to
// implement PrepareEndpoints and must not be called from request handlers or tests; call
// PrepareEndpoints on the Config instead.
func (cfg *Config) prepareEndpointPatterns() {
	if cfg == nil {
		return
	}
	for endpointIndex := range cfg.Endpoints {
		cfg.Endpoints[endpointIndex].PathParts = strings.Split(cleanEndpointPath(cfg.Endpoints[endpointIndex].Path), "/")
	}
}

// cleanEndpointPath normalizes pattern and request paths into the same
// canonical form (leading slash prepended, then path.Clean) so they compare
// in one space.
func cleanEndpointPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// MatchEndpoint reports whether requestPath matches the configured endpoint pattern.
// Both sides are normalized with cleanEndpointPath; matching is exact by segment count
// against the endpoint pattern (after PrepareEndpoints). A named capture segment such as
// "{tenant}" or a wildcard "*" matches exactly one request segment; neither matches zero
// or multiple trailing segments.
func MatchEndpoint(requestPath string, endpoint Endpoint) bool {
	return matchEndpoint(requestPath, endpoint)
}

func matchEndpoint(requestPath string, endpoint Endpoint) bool {
	patternParts := endpoint.PathParts
	if len(patternParts) == 0 {
		return false
	}
	requestPath = cleanEndpointPath(requestPath)
	endpointParts := strings.Split(requestPath, "/")
	if len(endpointParts) != len(patternParts) {
		return false
	}
	for segmentIndex, patternSegment := range patternParts {
		if strings.HasPrefix(patternSegment, "{") && strings.HasSuffix(patternSegment, "}") {
			continue
		}
		if patternSegment == "*" {
			continue
		}
		if strings.ContainsAny(patternSegment, "{}") {
			return false
		}
		if endpointParts[segmentIndex] != patternSegment {
			return false
		}
	}
	return true
}

// extractPathCaptures extracts named captures from a request path that has already been
// confirmed to match the endpoint pattern via matchEndpoint. A segment such as {tenant}
// captures one request segment under the key "tenant". The legacy "*" segment is not captured.
func extractPathCaptures(requestPath string, endpoint Endpoint) map[string]string {
	requestPath = cleanEndpointPath(requestPath)
	endpointParts := strings.Split(requestPath, "/")
	captured := map[string]string{}
	for segmentIndex, patternSegment := range endpoint.PathParts {
		if strings.HasPrefix(patternSegment, "{") && strings.HasSuffix(patternSegment, "}") {
			name := patternSegment[1 : len(patternSegment)-1]
			captured[name] = endpointParts[segmentIndex]
		}
	}
	return captured
}

func validPathCaptureName(name string) bool {
	if name == "" {
		return false
	}
	for index, char := range name {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (index > 0 && char >= '0' && char <= '9') || (index > 0 && char == '_') {
			continue
		}
		return false
	}
	return true
}

func matchMethods(fromRequest string, fromConfig []string) bool {
	if len(fromConfig) == 0 {
		return false
	}
	requestMethod := strings.ToLower(fromRequest)
	for _, configuredMethod := range fromConfig {
		if strings.ToLower(configuredMethod) == requestMethod {
			return true
		}
	}
	return false
}

// ValidateAuthorizationConfig checks Format2 authorization.endpoints for inconsistencies
// that would otherwise fail silently or confusingly at runtime. It is invoked after loading
// the config file.
func ValidateAuthorizationConfig(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	normalizedPaths := map[string]int{}
	for endpointIndex, endpoint := range cfg.Endpoints {
		if strings.TrimSpace(endpoint.Path) == "" {
			return fmt.Errorf("authorization.endpoints[%d]: path must be non-empty", endpointIndex)
		}
		normalized := cleanEndpointPath(endpoint.Path)
		if previousIndex, exists := normalizedPaths[normalized]; exists {
			// Identical-rule duplicates are harmless redundancy; different rules
			// would silently flip which entry matches.
			if !reflect.DeepEqual(endpoint.Mappings, cfg.Endpoints[previousIndex].Mappings) {
				return fmt.Errorf(
					"authorization.endpoints[%d] (path %q): normalizes to the same path %q as authorization.endpoints[%d] (path %q) with different rules; only the first entry would ever match",
					endpointIndex, endpoint.Path, normalized, previousIndex, cfg.Endpoints[previousIndex].Path,
				)
			}
		} else {
			normalizedPaths[normalized] = endpointIndex
		}
		if len(endpoint.Mappings) == 0 {
			return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings must contain at least one entry", endpointIndex, endpoint.Path)
		}
		captureNames := map[string]struct{}{}
		for _, segment := range strings.Split(endpoint.Path, "/") {
			if strings.HasPrefix(segment, "{") || strings.HasSuffix(segment, "}") || strings.ContainsAny(segment, "{}") {
				if len(segment) < 3 || segment[0] != '{' || segment[len(segment)-1] != '}' {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): malformed path capture %q", endpointIndex, endpoint.Path, segment)
				}
				name := segment[1 : len(segment)-1]
				if !validPathCaptureName(name) {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): invalid path capture name %q", endpointIndex, endpoint.Path, name)
				}
				if _, exists := captureNames[name]; exists {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): duplicate path capture %q", endpointIndex, endpoint.Path, name)
				}
				captureNames[name] = struct{}{}
			}
		}
		for mappingIndex, mapping := range endpoint.Mappings {
			if len(mapping.Methods) == 0 {
				return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings[%d] must specify a non-empty methods list", endpointIndex, endpoint.Path, mappingIndex)
			}
			if len(mapping.Resources) == 0 {
				return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings[%d] must contain at least one resource rule", endpointIndex, endpoint.Path, mappingIndex)
			}
			for resourceIndex, rule := range mapping.Resources {
				if err := validateEndpointResourceRuleRewrites(endpointIndex, endpoint.Path, mappingIndex, resourceIndex, &rule.Rewrites); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateEndpointResourceRuleRewrites(endpointIndex int, endpointPath string, mappingIndex, resourceIndex int, rewrites *SubjectAccessReviewRewrites) error {
	if rewrites == nil {
		return nil
	}
	if rewrites.ByHTTPHeader != nil && strings.TrimSpace(rewrites.ByHTTPHeader.Name) == "" {
		return fmt.Errorf(
			"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].rewrites.byHttpHeader must specify a non-empty name",
			endpointIndex, endpointPath, mappingIndex, resourceIndex,
		)
	}
	if rewrites.ByQueryParameter != nil && strings.TrimSpace(rewrites.ByQueryParameter.Name) == "" {
		return fmt.Errorf(
			"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].rewrites.byQueryParameter must specify a non-empty name",
			endpointIndex, endpointPath, mappingIndex, resourceIndex,
		)
	}
	return nil
}

// HTTPToKubeVerb maps an HTTP method to a Kubernetes API verb.
func HTTPToKubeVerb(httpVerb string) string {
	switch httpVerb {
	case http.MethodGet:
		return "get"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodDelete:
		return "delete"
	case http.MethodPatch:
		return "patch"
	case http.MethodOptions:
		return "options"
	case http.MethodHead:
		return "head"
	default:
		return ""
	}
}

func applyEndpointFieldTemplate(templateString string, values TemplateData) (string, error) {
	if templateString == "" {
		return "", nil
	}
	tmpl, err := template.New("endpointField").Parse(templateString)
	if err != nil {
		return "", fmt.Errorf("parse template %q: %w", templateString, err)
	}
	output := bytes.NewBuffer(nil)
	if err := tmpl.Execute(output, values); err != nil {
		return "", fmt.Errorf("execute template %q: %w", templateString, err)
	}
	return output.String(), nil
}

func expandEndpointResourceField(fieldName, templateString string, templateData TemplateData) (string, error) {
	s, err := applyEndpointFieldTemplate(templateString, templateData)
	if err != nil {
		return "", fmt.Errorf("resourceAttributes.%s: %w", fieldName, err)
	}
	return s, nil
}

// rulesForEndpointMethod returns the resource rules from the first mapping that accepts
// request.Method. The second return value is false when the endpoint path matched but no
// mapping listed the HTTP method (caller should treat as method not allowed for that path).
func rulesForEndpointMethod(request *http.Request, endpoint Endpoint) ([]EndpointResourceRule, bool) {
	for _, mapping := range endpoint.Mappings {
		if matchMethods(request.Method, mapping.Methods) {
			return mapping.Resources, true
		}
	}
	return nil, false
}

// EndpointAttributesFromRequest derives SAR attributes from authorization.endpoints (Format2).
// If the request path matches any endpoint entry, matched is true and Format1 top-level
// resourceAttributes/rewrites must not be used for that request (even when attrs is empty or err is set).
// If the path matches but no mapping accepts the request HTTP method, it returns matched==true
// and err==ErrEndpointMethodNotAllowed (use errors.Is).
func EndpointAttributesFromRequest(userInfo user.Info, request *http.Request, cfg *Config) (attrs []authorizer.Attributes, matched bool, err error) {
	if cfg == nil || len(cfg.Endpoints) == 0 {
		return nil, false, nil
	}
	for _, endpoint := range cfg.Endpoints {
		if !matchEndpoint(request.URL.Path, endpoint) {
			continue
		}
		rules, methodOK := rulesForEndpointMethod(request, endpoint)
		if !methodOK {
			return nil, true, ErrEndpointMethodNotAllowed
		}
		pathParams := extractPathCaptures(request.URL.Path, endpoint)
		attrs, err := attributesFromEndpointResourceRules(userInfo, request, rules, pathParams)
		return attrs, true, err
	}
	return nil, false, nil
}

// maxEndpointAuthorizationRecords caps how many SubjectAccessReview records
// one request may produce; each record costs one SAR webhook call to the API
// server. Legitimate configs use one rewrite source per rule with single-digit
// repeated values, and even a rule combining both sources stays far below the
// cap (8 header values x 8 query values = 64), so 64 is an entire order of
// magnitude of headroom over sane use. Unbounded, a crafted request would be
// far worse: Go's default 1MB header budget fits ~70k duplicate values per
// header (~15 bytes per line), and the cartesian product across rewrites
// reaches billions of records; the cap bounds worst-case cost at 64 SAR calls
// per request.
const maxEndpointAuthorizationRecords = 64

func attributesFromEndpointResourceRules(userInfo user.Info, request *http.Request, rules []EndpointResourceRule, pathParams map[string]string) ([]authorizer.Attributes, error) {
	var attrsOut []authorizer.Attributes
	for _, rule := range rules {
		headerValues, err := endpointRewriteHeaderValues(request, &rule.Rewrites)
		if err != nil {
			return nil, err
		}
		queryValues, err := endpointRewriteQueryValues(request, &rule.Rewrites)
		if err != nil {
			return nil, err
		}
		// The reverse proxy forwards every repeated header/query value to the
		// upstream untouched, so authorization must cover every value: one
		// record per rewrite value (cartesian when a rule combines header
		// and query rewrites), bounded across all rules by the record budget.
		remaining := maxEndpointAuthorizationRecords - len(attrsOut)
		if len(headerValues)*len(queryValues) > remaining {
			return nil, fmt.Errorf(
				"endpoint rewrite expansion exceeds %d authorization records for a single request",
				maxEndpointAuthorizationRecords,
			)
		}
		for _, headerValue := range headerValues {
			for _, queryValue := range queryValues {
				templateData := TemplateData{
					FromMethod:      HTTPToKubeVerb(request.Method),
					PathParams:      pathParams,
					FromHeader:      headerValue,
					FromQueryString: queryValue,
				}
				if templateData.FromHeader != "" {
					templateData.Value = templateData.FromHeader
				} else {
					templateData.Value = templateData.FromQueryString
				}

				attr, err := buildEndpointResourceAttributes(userInfo, rule.ResourceAttributes, templateData)
				if err != nil {
					return nil, err
				}
				attrsOut = append(attrsOut, attr)
			}
		}
	}
	return attrsOut, nil
}

// endpointRewriteHeaderValues returns all rewrite-header values; a single
// empty value when the rule has no header rewrite.
func endpointRewriteHeaderValues(request *http.Request, rewrites *SubjectAccessReviewRewrites) ([]string, error) {
	if rewrites == nil || rewrites.ByHTTPHeader == nil || rewrites.ByHTTPHeader.Name == "" {
		return []string{""}, nil
	}
	name := rewrites.ByHTTPHeader.Name
	values := request.Header.Values(name)
	if len(values) == 0 || values[0] == "" {
		return nil, fmt.Errorf("required header %q is missing", name)
	}
	return values, nil
}

// endpointRewriteQueryValues returns all rewrite-query values; a single
// empty value when the rule has no query rewrite.
func endpointRewriteQueryValues(request *http.Request, rewrites *SubjectAccessReviewRewrites) ([]string, error) {
	name := rewriteQueryParamName(rewrites)
	if name == "" {
		return []string{""}, nil
	}
	values, ok := request.URL.Query()[name]
	if !ok || len(values) == 0 {
		return nil, fmt.Errorf("required query parameter %q is missing", name)
	}
	return values, nil
}

func buildEndpointResourceAttributes(userInfo user.Info, resAttrs ResourceAttributes, templateData TemplateData) (authorizer.Attributes, error) {
	verb, err := expandEndpointResourceField("verb", resAttrs.Verb, templateData)
	if err != nil {
		return nil, err
	}
	if verb == "" {
		verb = templateData.FromMethod
	}

	namespace, err := expandEndpointResourceField("namespace", resAttrs.Namespace, templateData)
	if err != nil {
		return nil, err
	}
	apiGroup, err := expandEndpointResourceField("apiGroup", resAttrs.APIGroup, templateData)
	if err != nil {
		return nil, err
	}
	apiVersion, err := expandEndpointResourceField("apiVersion", resAttrs.APIVersion, templateData)
	if err != nil {
		return nil, err
	}
	resource, err := expandEndpointResourceField("resource", resAttrs.Resource, templateData)
	if err != nil {
		return nil, err
	}
	subresource, err := expandEndpointResourceField("subresource", resAttrs.Subresource, templateData)
	if err != nil {
		return nil, err
	}
	name, err := expandEndpointResourceField("name", resAttrs.Name, templateData)
	if err != nil {
		return nil, err
	}

	return authorizer.AttributesRecord{
		User:            userInfo,
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        apiGroup,
		APIVersion:      apiVersion,
		Resource:        resource,
		Subresource:     subresource,
		Name:            name,
		ResourceRequest: true,
	}, nil
}

func rewriteQueryParamName(rewrites *SubjectAccessReviewRewrites) string {
	if rewrites.ByQueryParameter != nil && rewrites.ByQueryParameter.Name != "" {
		return rewrites.ByQueryParameter.Name
	}
	return ""
}

// CollectRewriteParams gathers rewrite values for Format1 authorization using the same
// header and query keys as SubjectAccessReviewRewrites.
func CollectRewriteParams(request *http.Request, rewrites *SubjectAccessReviewRewrites) []string {
	if rewrites == nil {
		return nil
	}
	var params []string
	if rewrites.ByQueryParameter != nil && rewrites.ByQueryParameter.Name != "" {
		if queryValues, ok := request.URL.Query()[rewrites.ByQueryParameter.Name]; ok {
			params = append(params, queryValues...)
		}
	}

	if rewrites.ByHTTPHeader != nil && rewrites.ByHTTPHeader.Name != "" {
		headerValues := request.Header.Values(rewrites.ByHTTPHeader.Name)
		if len(headerValues) > 0 {
			params = append(params, headerValues...)
		}
	}

	return params
}
