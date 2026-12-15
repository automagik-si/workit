package mcp

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:generate go run ./cataloggen -out catalog_google.json

//go:embed catalog_google.json
var embeddedGoogleReadCatalogJSON []byte

const (
	googleReadCatalogSchemaVersion = "workit.google_read_catalog.v1"
	defaultDescribeLimit           = 5
	maxDescribeLimit               = 10
)

var errCatalogIntegrity = errors.New("mcp: embedded google read catalog integrity check failed")

type googleReadCatalog struct {
	SchemaVersion string      `json:"schema_version"`
	SDKModule     string      `json:"sdk_module"`
	SDKVersion    string      `json:"sdk_version"`
	CatalogHash   string      `json:"catalog_hash"`
	Operations    []catalogOp `json:"operations"`
	byID          map[string]*catalogOp
	services      []string
}

type catalogOp struct {
	ID                 string         `json:"id"`
	Service            string         `json:"service"`
	Version            string         `json:"version"`
	Description        string         `json:"description"`
	RootURL            string         `json:"root_url"`
	ServicePath        string         `json:"service_path"`
	Path               string         `json:"path"`
	HTTPMethod         string         `json:"http_method"`
	Params             []catalogParam `json:"params"`
	RequiredAnyOf      [][]string     `json:"required_any_of,omitempty"`
	Scopes             []string       `json:"scopes"`
	PageTokenParam     string         `json:"page_token_param,omitempty"`
	PageSizeParam      string         `json:"page_size_param,omitempty"`
	NextPageTokenField string         `json:"next_page_token_field,omitempty"`
	SupportsFields     bool           `json:"supports_fields"`
	RequiresFields     bool           `json:"requires_fields,omitempty"`
	Aliases            []string       `json:"aliases,omitempty"`
	Example            map[string]any `json:"example,omitempty"`

	paramsByName map[string]*catalogParam
	patternCache map[string]*regexp.Regexp
}

type catalogParam struct {
	Name           string   `json:"name"`
	Location       string   `json:"location"`
	Type           string   `json:"type"`
	Required       bool     `json:"required,omitempty"`
	AllowEmpty     bool     `json:"allow_empty,omitempty"`
	Repeated       bool     `json:"repeated,omitempty"`
	Enum           []string `json:"enum,omitempty"`
	Default        string   `json:"default,omitempty"`
	Pattern        string   `json:"pattern,omitempty"`
	Description    string   `json:"description,omitempty"`
	ServerInjected string   `json:"server_injected,omitempty"`
}

var (
	googleCatalogOnce sync.Once
	googleCatalogInst *googleReadCatalog
	googleCatalogErr  error
)

func loadGoogleReadCatalog() (*googleReadCatalog, error) {
	googleCatalogOnce.Do(func() {
		googleCatalogInst, googleCatalogErr = parseGoogleReadCatalog(embeddedGoogleReadCatalogJSON)
	})

	return googleCatalogInst, googleCatalogErr
}

func parseGoogleReadCatalog(raw []byte) (*googleReadCatalog, error) {
	var cat googleReadCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse embedded google read catalog: %w", err)
	}

	cat.byID = make(map[string]*catalogOp, len(cat.Operations))
	serviceSet := make(map[string]struct{}, 8)

	for i := range cat.Operations {
		op := &cat.Operations[i]
		op.paramsByName = make(map[string]*catalogParam, len(op.Params))
		op.patternCache = make(map[string]*regexp.Regexp)

		for j := range op.Params {
			p := &op.Params[j]
			op.paramsByName[p.Name] = p

			if p.Pattern != "" {
				re, err := regexp.Compile(p.Pattern)
				if err != nil {
					return nil, fmt.Errorf("compile pattern %q for %s.%s: %w", p.Pattern, op.ID, p.Name, err)
				}

				op.patternCache[p.Name] = re
			}
		}

		for _, group := range op.RequiredAnyOf {
			if len(group) == 0 {
				return nil, fmt.Errorf("%w: empty required_any_of group on %s", errCatalogIntegrity, op.ID)
			}

			for _, name := range group {
				if _, exists := op.paramsByName[name]; !exists {
					return nil, fmt.Errorf("%w: unknown required_any_of param %s.%s", errCatalogIntegrity, op.ID, name)
				}
			}
		}

		cat.byID[op.ID] = op
		serviceSet[op.Service] = struct{}{}
	}

	cat.services = make([]string, 0, len(serviceSet))
	for svc := range serviceSet {
		cat.services = append(cat.services, svc)
	}

	sort.Strings(cat.services)

	computedHash, err := computeGoogleCatalogHash(&cat)
	if err != nil {
		return nil, err
	}

	if cat.CatalogHash == "" || computedHash != cat.CatalogHash {
		return nil, fmt.Errorf("%w: digest mismatch", errCatalogIntegrity)
	}

	return &cat, nil
}

func computeGoogleCatalogHash(cat *googleReadCatalog) (string, error) {
	if cat == nil {
		return "", nil
	}

	copyCat := googleReadCatalog{
		SchemaVersion: cat.SchemaVersion,
		SDKModule:     cat.SDKModule,
		SDKVersion:    cat.SDKVersion,
		CatalogHash:   "",
		Operations:    cat.Operations,
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(copyCat); err != nil {
		return "", fmt.Errorf("encode catalog for digest: %w", err)
	}

	sum := sha256.Sum256(buf.Bytes())

	return hex.EncodeToString(sum[:]), nil
}

func (c *googleReadCatalog) lookup(opID string) (*catalogOp, bool) {
	if c == nil {
		return nil, false
	}

	op, ok := c.byID[strings.TrimSpace(opID)]

	return op, ok
}

type scoredOp struct {
	op    *catalogOp
	score int
}

func (c *googleReadCatalog) search(query, service string, limit int) ([]*catalogOp, int) {
	if c == nil {
		return nil, 0
	}

	if limit <= 0 {
		limit = defaultDescribeLimit
	}

	if limit > maxDescribeLimit {
		limit = maxDescribeLimit
	}

	normService := strings.ToLower(strings.TrimSpace(service))
	normQuery := strings.ToLower(strings.TrimSpace(query))
	tokens := tokenizeSearchQuery(normQuery)

	scored := make([]scoredOp, 0, len(c.Operations))

	for i := range c.Operations {
		op := &c.Operations[i]
		if normService != "" && op.Service != normService {
			continue
		}

		if normQuery == "" {
			scored = append(scored, scoredOp{op: op, score: 1})
			continue
		}

		s := scoreCatalogOp(op, normQuery, tokens)
		if s > 0 {
			scored = append(scored, scoredOp{op: op, score: s})
		}
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}

		return scored[i].op.ID < scored[j].op.ID
	})

	total := len(scored)
	if len(scored) > limit {
		scored = scored[:limit]
	}

	out := make([]*catalogOp, 0, len(scored))
	for _, item := range scored {
		out = append(out, item.op)
	}

	return out, total
}

func (c *googleReadCatalog) closestOps(rawOp string, maxSuggestions int) []string {
	if c == nil || maxSuggestions <= 0 {
		return nil
	}

	matches, _ := c.search(rawOp, "", maxSuggestions)
	if len(matches) == 0 {
		// Fall back to matching the service prefix (first dot segment).
		if idx := strings.IndexByte(strings.TrimSpace(rawOp), '.'); idx > 0 {
			matches, _ = c.search("", rawOp[:idx], maxSuggestions)
		}
	}

	if len(matches) == 0 {
		matches, _ = c.search("", "", maxSuggestions)
	}

	out := make([]string, 0, len(matches))
	for _, op := range matches {
		out = append(out, op.ID)
	}

	return out
}

func tokenizeSearchQuery(query string) []string {
	if query == "" {
		return nil
	}

	split := strings.FieldsFunc(query, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})

	seen := make(map[string]struct{}, len(split))
	out := make([]string, 0, len(split))

	for _, tok := range split {
		if tok == "" {
			continue
		}

		if _, ok := seen[tok]; ok {
			continue
		}

		seen[tok] = struct{}{}
		out = append(out, tok)
	}

	return out
}

func scoreCatalogOp(op *catalogOp, normQuery string, tokens []string) int {
	return scoreOpMetadata(op.ID, op.Service, op.Description, op.Aliases, op.Params, normQuery, tokens)
}

func scoreOpMetadata(
	id string,
	service string,
	desc string,
	aliases []string,
	params []catalogParam,
	normQuery string,
	tokens []string,
) int {
	lowerID := strings.ToLower(id)
	lowerDesc := strings.ToLower(desc)
	score := 0

	switch {
	case lowerID == normQuery:
		score += 1000
	case strings.HasPrefix(lowerID, normQuery):
		score += 300
	case strings.Contains(lowerID, normQuery):
		score += 180
	}

	if service == normQuery {
		score += 200
	}

	for _, alias := range aliases {
		lowerAlias := strings.ToLower(alias)
		if lowerAlias == normQuery {
			score += 250
		} else if strings.Contains(lowerAlias, normQuery) {
			score += 90
		}
	}

	for _, tok := range tokens {
		if service == tok {
			score += 80
		}

		if strings.Contains(lowerID, tok) {
			score += 60
		}

		for _, alias := range aliases {
			lowerAlias := strings.ToLower(alias)
			if lowerAlias == tok {
				score += 70
			} else if strings.Contains(lowerAlias, tok) {
				score += 30
			}
		}

		if strings.Contains(lowerDesc, tok) {
			score += 20
		}

		for _, p := range params {
			if strings.Contains(strings.ToLower(p.Name), tok) {
				score += 10
				break
			}
		}
	}

	return score
}

func (op *catalogOp) requiredParamNames() []string {
	out := make([]string, 0, len(op.Params))

	for _, p := range op.Params {
		if p.Required && p.ServerInjected == "" {
			out = append(out, p.Name)
		}
	}

	return out
}

func (op *catalogOp) validParamNames() []string {
	out := make([]string, 0, len(op.Params))

	for _, p := range op.Params {
		out = append(out, p.Name)
	}

	return out
}

func (op *catalogOp) isPaginated() bool {
	return op.PageTokenParam != ""
}
