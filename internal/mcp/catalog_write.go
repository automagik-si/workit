package mcp

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/automagik-si/workit/internal/mcp/writepolicy"
)

//go:generate go run ./cataloggen -kind write -out catalog_google_write.json

//go:embed catalog_google_write.json
var embeddedGoogleWriteCatalogJSON []byte

var errWriteCatalogIntegrity = errors.New("mcp: embedded google write catalog integrity check failed")

type googleWriteCatalog struct {
	SchemaVersion string    `json:"schema_version"`
	SDKModule     string    `json:"sdk_module"`
	SDKVersion    string    `json:"sdk_version"`
	CatalogHash   string    `json:"catalog_hash"`
	Operations    []writeOp `json:"operations"`
	byID          map[string]*writeOp
	services      []string
}

type writeOp struct {
	ID            string         `json:"id"`
	Service       string         `json:"service"`
	Version       string         `json:"version"`
	Description   string         `json:"description"`
	Origin        string         `json:"origin"`
	RootURL       string         `json:"root_url"`
	ServicePath   string         `json:"service_path"`
	Path          string         `json:"path"`
	HTTPMethod    string         `json:"http_method"`
	Params        []catalogParam `json:"params"`
	Scopes        []string       `json:"scopes"`
	RequestRef    string         `json:"request_ref"`
	ResponseRef   string         `json:"response_ref"`
	BodyValidator string         `json:"body_validator"`
	BodySchema    map[string]any `json:"body_schema"`
	Aliases       []string       `json:"aliases,omitempty"`
	Example       map[string]any `json:"example,omitempty"`

	host         string
	paramsByName map[string]*catalogParam
	patternCache map[string]*regexp.Regexp
}

var (
	googleWriteCatalogOnce sync.Once
	googleWriteCatalogInst *googleWriteCatalog
	googleWriteCatalogErr  error
)

func loadGoogleWriteCatalog() (*googleWriteCatalog, error) {
	googleWriteCatalogOnce.Do(func() {
		readCat, err := loadGoogleReadCatalog()
		if err != nil {
			googleWriteCatalogErr = err
			return
		}

		googleWriteCatalogInst, googleWriteCatalogErr = parseGoogleWriteCatalog(embeddedGoogleWriteCatalogJSON, readCat)
	})

	return googleWriteCatalogInst, googleWriteCatalogErr
}

func parseGoogleWriteCatalog(raw []byte, readCatalog *googleReadCatalog) (*googleWriteCatalog, error) {
	var cat googleWriteCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse embedded google write catalog: %w", err)
	}

	if cat.SchemaVersion != writepolicy.SchemaVersion {
		return nil, fmt.Errorf("%w: schema_version %q != %q", errWriteCatalogIntegrity, cat.SchemaVersion, writepolicy.SchemaVersion)
	}

	if strings.TrimSpace(cat.SDKModule) == "" || strings.TrimSpace(cat.SDKVersion) == "" {
		return nil, fmt.Errorf("%w: missing sdk metadata", errWriteCatalogIntegrity)
	}

	computedHash, err := computeGoogleWriteCatalogHash(&cat)
	if err != nil {
		return nil, err
	}

	if cat.CatalogHash == "" || computedHash != cat.CatalogHash {
		return nil, fmt.Errorf("%w: digest mismatch", errWriteCatalogIntegrity)
	}

	policies := writepolicy.Operations()
	if len(cat.Operations) != len(policies) {
		return nil, fmt.Errorf("%w: operation count %d != policy count %d", errWriteCatalogIntegrity, len(cat.Operations), len(policies))
	}

	cat.byID = make(map[string]*writeOp, len(cat.Operations))
	serviceSet := make(map[string]struct{}, 4)

	for i := range cat.Operations {
		op := &cat.Operations[i]

		if _, dup := cat.byID[op.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate operation id %q", errWriteCatalogIntegrity, op.ID)
		}

		if readCatalog != nil {
			if _, overlaps := readCatalog.lookup(op.ID); overlaps {
				return nil, fmt.Errorf("%w: write operation %q overlaps read catalog", errWriteCatalogIntegrity, op.ID)
			}
		}

		pol, ok := writepolicy.Lookup(op.ID)
		if !ok {
			return nil, fmt.Errorf("%w: unlisted write operation %q", errWriteCatalogIntegrity, op.ID)
		}

		if err := validateWriteOpAgainstPolicy(op, pol); err != nil {
			return nil, err
		}

		cat.byID[op.ID] = op
		serviceSet[op.Service] = struct{}{}
	}

	cat.services = make([]string, 0, len(serviceSet))
	for svc := range serviceSet {
		cat.services = append(cat.services, svc)
	}

	sort.Strings(cat.services)

	return &cat, nil
}

func validateWriteOpAgainstPolicy(op *writeOp, pol writepolicy.OpPolicy) error {
	if op.Service != pol.Service ||
		op.Version != pol.Version ||
		op.Origin != pol.Origin ||
		op.RootURL != pol.RootURL ||
		op.ServicePath != pol.ServicePath ||
		op.Path != pol.Path ||
		op.HTTPMethod != pol.HTTPMethod ||
		op.RequestRef != pol.RequestRef ||
		op.ResponseRef != pol.ResponseRef ||
		op.BodyValidator != pol.BodyValidator {
		return fmt.Errorf("%w: policy mismatch for %s", errWriteCatalogIntegrity, op.ID)
	}

	if !writepolicy.IsKnownBodyValidator(op.BodyValidator) {
		return fmt.Errorf("%w: unknown body validator %q on %s", errWriteCatalogIntegrity, op.BodyValidator, op.ID)
	}

	originURL, err := url.Parse(op.Origin)
	if err != nil ||
		originURL.Scheme != httpsScheme ||
		originURL.User != nil ||
		originURL.Port() != "" ||
		originURL.Host != pol.Host ||
		originURL.Path != "" ||
		originURL.RawQuery != "" ||
		originURL.Fragment != "" {
		return fmt.Errorf("%w: invalid origin %q on %s", errWriteCatalogIntegrity, op.Origin, op.ID)
	}

	if len(op.Scopes) == 0 || !slices.Equal(op.Scopes, pol.Scopes) {
		return fmt.Errorf("%w: scopes mismatch on %s", errWriteCatalogIntegrity, op.ID)
	}

	for _, scope := range op.Scopes {
		if strings.TrimSpace(scope) == "" {
			return fmt.Errorf("%w: empty scope on %s", errWriteCatalogIntegrity, op.ID)
		}
	}

	actualParams := make([]writepolicy.ParamPolicy, 0, len(op.Params))
	op.paramsByName = make(map[string]*catalogParam, len(op.Params))
	op.patternCache = make(map[string]*regexp.Regexp)

	for j := range op.Params {
		p := &op.Params[j]
		if _, dup := op.paramsByName[p.Name]; dup {
			return fmt.Errorf("%w: duplicate param %s.%s", errWriteCatalogIntegrity, op.ID, p.Name)
		}

		if p.Repeated || p.ServerInjected != "" || p.AllowEmpty {
			return fmt.Errorf("%w: unsupported param flags on %s.%s", errWriteCatalogIntegrity, op.ID, p.Name)
		}

		op.paramsByName[p.Name] = p

		if p.Pattern != "" {
			re, compErr := regexp.Compile(p.Pattern)
			if compErr != nil {
				return fmt.Errorf("compile write param pattern %q for %s.%s: %w", p.Pattern, op.ID, p.Name, compErr)
			}

			op.patternCache[p.Name] = re
		}

		actualParams = append(actualParams, writepolicy.ParamPolicy{
			Name:     p.Name,
			Location: p.Location,
			Type:     p.Type,
			Required: p.Required,
			Enum:     p.Enum,
		})
	}

	if !writepolicy.EqualParamSlices(actualParams, pol.Params) {
		return fmt.Errorf("%w: params mismatch on %s", errWriteCatalogIntegrity, op.ID)
	}

	op.host = pol.Host

	return nil
}

func computeGoogleWriteCatalogHash(cat *googleWriteCatalog) (string, error) {
	if cat == nil {
		return "", nil
	}

	copyCat := googleWriteCatalog{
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
		return "", fmt.Errorf("encode write catalog for digest: %w", err)
	}

	sum := sha256.Sum256(buf.Bytes())

	return hex.EncodeToString(sum[:]), nil
}

func (c *googleWriteCatalog) lookup(opID string) (*writeOp, bool) {
	if c == nil {
		return nil, false
	}

	op, ok := c.byID[strings.TrimSpace(opID)]

	return op, ok
}

type scoredWriteOp struct {
	op    *writeOp
	score int
}

func normalizeDescribeLimit(limit int) int {
	if limit <= 0 {
		return defaultDescribeLimit
	}

	if limit > maxDescribeLimit {
		return maxDescribeLimit
	}

	return limit
}

func (c *googleWriteCatalog) search(query, service string, limit int) ([]*writeOp, int) {
	if c == nil {
		return nil, 0
	}

	limit = normalizeDescribeLimit(limit)
	normService := strings.ToLower(strings.TrimSpace(service))
	normQuery := strings.ToLower(strings.TrimSpace(query))
	tokens := tokenizeSearchQuery(normQuery)

	scored := make([]scoredWriteOp, 0, len(c.Operations))

	for i := range c.Operations {
		op := &c.Operations[i]
		if normService != "" && op.Service != normService {
			continue
		}

		score := 1
		if normQuery != "" {
			score = scoreOpMetadata(op.ID, op.Service, op.Description, op.Aliases, op.Params, normQuery, tokens)
		}

		if score > 0 {
			scored = append(scored, scoredWriteOp{op: op, score: score})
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

	out := make([]*writeOp, 0, len(scored))
	for _, item := range scored {
		out = append(out, item.op)
	}

	return out, total
}

func (c *googleWriteCatalog) closestOps(rawOp string, maxSuggestions int) []string {
	if c == nil || maxSuggestions <= 0 {
		return nil
	}

	matches, _ := c.search(rawOp, "", maxSuggestions)
	if len(matches) == 0 {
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

func (op *writeOp) urlTemplate() string {
	return op.Origin + "/" + strings.TrimLeft(op.Path, "/")
}

func (op *writeOp) requiredParamNames() []string {
	out := make([]string, 0, len(op.Params))

	for _, p := range op.Params {
		if p.Required {
			out = append(out, p.Name)
		}
	}

	return out
}
