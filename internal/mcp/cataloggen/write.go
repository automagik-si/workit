package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/automagik-si/workit/internal/mcp/writepolicy"
)

var (
	errWritePolicyMismatch = errors.New("cataloggen: discovery write method does not match write policy")
	errWriteSchemaMissing  = errors.New("cataloggen: write operation schema reference missing from discovery doc")
	errWriteScopeMissing   = errors.New("cataloggen: policy write scope missing from discovery method")
	errWriteParamMismatch  = errors.New("cataloggen: write parameter does not match discovery doc")
	errWriteExampleInvalid = errors.New("cataloggen: write operation example violates policy contract")
)

type compiledWriteCatalog struct {
	SchemaVersion string                   `json:"schema_version"`
	SDKModule     string                   `json:"sdk_module"`
	SDKVersion    string                   `json:"sdk_version"`
	CatalogHash   string                   `json:"catalog_hash"`
	Operations    []compiledWriteOperation `json:"operations"`
}

type compiledWriteOperation struct {
	ID            string          `json:"id"`
	Service       string          `json:"service"`
	Version       string          `json:"version"`
	Description   string          `json:"description"`
	Origin        string          `json:"origin"`
	RootURL       string          `json:"root_url"`
	ServicePath   string          `json:"service_path"`
	Path          string          `json:"path"`
	HTTPMethod    string          `json:"http_method"`
	Params        []compiledParam `json:"params"`
	Scopes        []string        `json:"scopes"`
	RequestRef    string          `json:"request_ref"`
	ResponseRef   string          `json:"response_ref"`
	BodyValidator string          `json:"body_validator"`
	BodySchema    map[string]any  `json:"body_schema"`
	Aliases       []string        `json:"aliases,omitempty"`
	Example       map[string]any  `json:"example,omitempty"`
}

func generateWriteCatalog(apiDir, sdkVersion string) ([]byte, error) {
	discovered, err := loadDiscoveryMethods(apiDir)
	if err != nil {
		return nil, err
	}

	policies := writepolicy.Operations()
	ops := make([]compiledWriteOperation, 0, len(policies))

	for _, pol := range policies {
		if isExplicitlyExcluded(pol.ID) {
			return nil, fmt.Errorf("%w: %s", errExcludedOperation, pol.ID)
		}

		if _, overlapsRead := approvedOps[pol.ID]; overlapsRead {
			return nil, fmt.Errorf("%w: %s overlaps read catalog", errWritePolicyMismatch, pol.ID)
		}

		entry, ok := discovered[pol.ID]
		if !ok {
			return nil, fmt.Errorf("%w: %s", errMissingMethod, pol.ID)
		}

		compiled, compErr := compileWriteOperation(entry.spec, entry.doc, entry.method, pol)
		if compErr != nil {
			return nil, compErr
		}

		ops = append(ops, compiled)
	}

	cat := compiledWriteCatalog{
		SchemaVersion: writepolicy.SchemaVersion,
		SDKModule:     sdkModulePath,
		SDKVersion:    sdkVersion,
		Operations:    ops,
	}

	hash, err := computeCanonicalWriteHash(cat)
	if err != nil {
		return nil, err
	}

	cat.CatalogHash = hash

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(cat); err != nil {
		return nil, fmt.Errorf("encode write catalog: %w", err)
	}

	return buf.Bytes(), nil
}

func compileWriteOperation(
	spec serviceSpec,
	doc discoveryDoc,
	m discoveryMethod,
	pol writepolicy.OpPolicy,
) (compiledWriteOperation, error) {
	if m.SupportsMediaUpload {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s supports media upload", errExcludedOperation, m.ID)
	}

	if spec.Service != pol.Service || spec.Version != pol.Version {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s service/version=%s/%s want %s/%s", errWritePolicyMismatch, m.ID, spec.Service, spec.Version, pol.Service, pol.Version)
	}

	if strings.TrimSpace(doc.RootURL) != pol.RootURL || strings.TrimSpace(doc.ServicePath) != pol.ServicePath {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s root_url=%q service_path=%q", errWritePolicyMismatch, m.ID, doc.RootURL, doc.ServicePath)
	}

	if !strings.EqualFold(strings.TrimSpace(m.HTTPMethod), pol.HTTPMethod) || strings.TrimSpace(m.Path) != pol.Path {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s method/path=%s %s want %s %s", errWritePolicyMismatch, m.ID, m.HTTPMethod, m.Path, pol.HTTPMethod, pol.Path)
	}

	if !writepolicy.IsKnownBodyValidator(pol.BodyValidator) {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s unknown body validator %q", errWritePolicyMismatch, m.ID, pol.BodyValidator)
	}

	opDesc := compactDescription(pol.Description)
	if opDesc == "" {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s missing policy description", errWritePolicyMismatch, m.ID)
	}

	if m.Request == nil || strings.TrimSpace(m.Request.Ref) != pol.RequestRef {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s request.$ref mismatch (want %q)", errWriteSchemaMissing, m.ID, pol.RequestRef)
	}

	if _, exists := doc.Schemas[pol.RequestRef]; !exists {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s request schema %q not in discovery schemas", errWriteSchemaMissing, m.ID, pol.RequestRef)
	}

	if m.Response == nil || strings.TrimSpace(m.Response.Ref) != pol.ResponseRef {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s response.$ref mismatch (want %q)", errWriteSchemaMissing, m.ID, pol.ResponseRef)
	}

	if _, exists := doc.Schemas[pol.ResponseRef]; !exists {
		return compiledWriteOperation{}, fmt.Errorf("%w: %s response schema %q not in discovery schemas", errWriteSchemaMissing, m.ID, pol.ResponseRef)
	}

	scopes, err := filterWriteScopes(m.ID, m.Scopes, pol.Scopes)
	if err != nil {
		return compiledWriteOperation{}, err
	}

	params, err := compileWriteParams(m.ID, m.Parameters, pol.Params)
	if err != nil {
		return compiledWriteOperation{}, err
	}

	aliases := slices.Clone(pol.Aliases)
	sort.Strings(aliases)

	compiled := compiledWriteOperation{
		ID:            pol.ID,
		Service:       pol.Service,
		Version:       pol.Version,
		Description:   opDesc,
		Origin:        pol.Origin,
		RootURL:       pol.RootURL,
		ServicePath:   pol.ServicePath,
		Path:          pol.Path,
		HTTPMethod:    pol.HTTPMethod,
		Params:        params,
		Scopes:        scopes,
		RequestRef:    pol.RequestRef,
		ResponseRef:   pol.ResponseRef,
		BodyValidator: pol.BodyValidator,
		BodySchema:    pol.BodySchema,
		Aliases:       aliases,
		Example:       pol.Example,
	}

	if err := validateCompiledWriteExample(compiled); err != nil {
		return compiledWriteOperation{}, err
	}

	return compiled, nil
}

func filterWriteScopes(opID string, discoveryScopes, policyScopes []string) ([]string, error) {
	if len(policyScopes) == 0 {
		return nil, fmt.Errorf("%w: %s policy scopes empty", errNoApprovedScopes, opID)
	}

	discSet := make(map[string]struct{}, len(discoveryScopes))
	for _, s := range discoveryScopes {
		discSet[strings.TrimSpace(s)] = struct{}{}
	}

	seen := make(map[string]struct{}, len(policyScopes))
	out := make([]string, 0, len(policyScopes))

	for _, req := range policyScopes {
		trimmed := strings.TrimSpace(req)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: %s blank policy scope", errWriteScopeMissing, opID)
		}

		if _, exists := discSet[trimmed]; !exists {
			return nil, fmt.Errorf("%w: %s scope %q absent from discovery", errWriteScopeMissing, opID, trimmed)
		}

		if _, dup := seen[trimmed]; dup {
			continue
		}

		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}

	sort.Strings(out)

	return out, nil
}

func compileWriteParams(
	opID string,
	discoveryParams map[string]discoveryParam,
	policyParams []writepolicy.ParamPolicy,
) ([]compiledParam, error) {
	sortedPolicy := slices.Clone(policyParams)
	sort.Slice(sortedPolicy, func(i, j int) bool {
		return sortedPolicy[i].Name < sortedPolicy[j].Name
	})

	out := make([]compiledParam, 0, len(sortedPolicy))

	for _, pp := range sortedPolicy {
		dp, exists := discoveryParams[pp.Name]
		if !exists {
			return nil, fmt.Errorf("%w: %s.%s missing from discovery", errWriteParamMismatch, opID, pp.Name)
		}

		loc := strings.ToLower(strings.TrimSpace(dp.Location))
		if loc != pp.Location {
			return nil, fmt.Errorf("%w: %s.%s location=%q want %q", errWriteParamMismatch, opID, pp.Name, loc, pp.Location)
		}

		pType := strings.ToLower(strings.TrimSpace(dp.Type))
		if pType == "" {
			pType = "string"
		}

		if pType != pp.Type {
			return nil, fmt.Errorf("%w: %s.%s type=%q want %q", errWriteParamMismatch, opID, pp.Name, pType, pp.Type)
		}

		if dp.Repeated {
			return nil, fmt.Errorf("%w: %s.%s repeated params not supported in D1 writes", errWriteParamMismatch, opID, pp.Name)
		}

		if dp.Required && !pp.Required {
			return nil, fmt.Errorf("%w: %s.%s required in discovery but optional in policy", errWriteParamMismatch, opID, pp.Name)
		}

		var enumVals []string

		if len(pp.Enum) > 0 {
			for _, allowed := range pp.Enum {
				if !slices.Contains(dp.Enum, allowed) {
					return nil, fmt.Errorf("%w: %s.%s enum value %q not in discovery enum %v", errWriteParamMismatch, opID, pp.Name, allowed, dp.Enum)
				}
			}

			enumVals = slices.Clone(pp.Enum)
		}

		paramDesc := compactDescription(pp.Description)
		if paramDesc == "" {
			return nil, fmt.Errorf("%w: %s.%s missing policy description", errWriteParamMismatch, opID, pp.Name)
		}

		out = append(out, compiledParam{
			Name:        pp.Name,
			Location:    pp.Location,
			Type:        pp.Type,
			Required:    pp.Required,
			Enum:        enumVals,
			Pattern:     strings.TrimSpace(dp.Pattern),
			Description: paramDesc,
		})
	}

	return out, nil
}

func validateCompiledWriteExample(op compiledWriteOperation) error {
	if len(op.Example) == 0 {
		return fmt.Errorf("%w: %s missing example", errWriteExampleInvalid, op.ID)
	}

	if gotOp, _ := op.Example["op"].(string); gotOp != op.ID {
		return fmt.Errorf("%w: %s example op=%q", errWriteExampleInvalid, op.ID, gotOp)
	}

	dryRun, hasDryRun := op.Example["dry_run"].(bool)
	if !hasDryRun || !dryRun {
		return fmt.Errorf("%w: %s example must set dry_run=true", errWriteExampleInvalid, op.ID)
	}

	bodyMap, ok := op.Example["body"].(map[string]any)
	if !ok || len(bodyMap) == 0 {
		return fmt.Errorf("%w: %s example must include non-empty body object", errWriteExampleInvalid, op.ID)
	}

	byName := make(map[string]compiledParam, len(op.Params))
	for _, p := range op.Params {
		byName[p.Name] = p
	}

	var argsMap map[string]any

	if rawArgs, hasArgs := op.Example[keyArgs]; hasArgs {
		var isMap bool

		argsMap, isMap = rawArgs.(map[string]any)
		if !isMap {
			return fmt.Errorf("%w: %s example args must be object", errWriteExampleInvalid, op.ID)
		}
	}

	for name, val := range argsMap {
		p, exists := byName[name]
		if !exists {
			return fmt.Errorf("%w: %s example references unknown param %q", errWriteExampleInvalid, op.ID, name)
		}

		strVal, isStr := val.(string)
		if !isStr || strings.TrimSpace(strVal) == "" {
			return fmt.Errorf("%w: %s example param %q must be non-blank string", errWriteExampleInvalid, op.ID, name)
		}

		if len(p.Enum) > 0 && !slices.Contains(p.Enum, strVal) {
			return fmt.Errorf("%w: %s example param %q=%q not in enum %v", errWriteExampleInvalid, op.ID, name, strVal, p.Enum)
		}
	}

	for _, p := range op.Params {
		if !p.Required {
			continue
		}

		val, exists := argsMap[p.Name]
		if !exists || !exampleValueNonEmpty(val) {
			return fmt.Errorf("%w: %s example missing required param %q", errWriteExampleInvalid, op.ID, p.Name)
		}
	}

	return nil
}

func computeCanonicalWriteHash(cat compiledWriteCatalog) (string, error) {
	cat.CatalogHash = ""

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(cat); err != nil {
		return "", fmt.Errorf("encode write catalog for hash: %w", err)
	}

	sum := sha256.Sum256(buf.Bytes())

	return hex.EncodeToString(sum[:]), nil
}
