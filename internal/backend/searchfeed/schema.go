package searchfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/alephnull-sh/deadair/internal/backend"
)

type target struct {
	name       string
	indices    []string
	dataStream bool
	status     backend.EvidenceStatus
	detail     string
}

func resolve(ctx context.Context, do requester, source string) target {
	t := target{name: source, status: backend.EvidenceIncomplete, detail: "producer source did not resolve to an open local index or data stream"}
	var out struct {
		Indices []struct {
			Name       string   `json:"name"`
			Attributes []string `json:"attributes"`
		} `json:"indices"`
		Aliases     []json.RawMessage `json:"aliases"`
		DataStreams []struct {
			Name           string   `json:"name"`
			BackingIndices []string `json:"backing_indices"`
			Attributes     []string `json:"attributes"`
		} `json:"data_streams"`
	}
	if err := request(ctx, do, http.MethodGet, "/_resolve/index/"+source, nil, &out); err != nil {
		t.status, t.detail = backend.EvidenceUnavailable, "producer source resolution could not be read"
		return t
	}
	if len(out.Aliases) != 0 {
		return t
	}
	switch {
	case len(out.Indices) == 1 && len(out.DataStreams) == 0:
		index := out.Indices[0]
		if index.Name == source && slices.Contains(index.Attributes, "open") && !slices.Contains(index.Attributes, "system") {
			t.indices = []string{index.Name}
		}
	case len(out.DataStreams) == 1 && len(out.Indices) == 0:
		stream := out.DataStreams[0]
		if stream.Name == source && !slices.Contains(stream.Attributes, "system") {
			t.indices = sorted(stream.BackingIndices)
			t.dataStream = true
		}
	}
	if len(t.indices) > 0 {
		t.status, t.detail = backend.EvidenceAssessed, ""
	}
	return t
}

func recheckDataStream(ctx context.Context, do requester, src target) target {
	current := resolve(ctx, do, src.name)
	if current.status == backend.EvidenceAssessed && (!current.dataStream || !slices.Equal(src.indices, current.indices)) {
		current.status = backend.EvidenceIncomplete
		current.detail = "producer data stream backing indices changed during measurement"
	}
	return current
}

type fieldCapability struct {
	Indices              []string `json:"indices"`
	Searchable           bool     `json:"searchable"`
	Aggregatable         bool     `json:"aggregatable"`
	NonSearchableIndices []string `json:"non_searchable_indices"`
	NonAggregatable      []string `json:"non_aggregatable_indices"`
}

type fieldMapping struct {
	Type        string                  `json:"type"`
	Normalizer  *string                 `json:"normalizer"`
	IgnoreAbove *int                    `json:"ignore_above"`
	NullValue   any                     `json:"null_value"`
	Script      *json.RawMessage        `json:"script"`
	Properties  map[string]fieldMapping `json:"properties"`
	Fields      map[string]fieldMapping `json:"fields"`
	Runtime     map[string]fieldMapping `json:"runtime"`
}

type mappingChecks struct {
	identity map[string]string
	sample   *sampleMapping
}

type sampleMapping struct {
	// Every sampled identity must fit the tightest explicit limit across the source.
	ignoreAbove *int
}

func (c client) schema(ctx context.Context, src target, fields []string, checks mappingChecks) (backend.EvidenceStatus, string) {
	var caps struct {
		Indices  []string                              `json:"indices"`
		Fields   map[string]map[string]fieldCapability `json:"fields"`
		Failures []json.RawMessage                     `json:"failures"`
		TimedOut bool                                  `json:"timed_out"`
		Shards   *shardCount                           `json:"_shards"`
	}
	path := "/" + src.name + "/_field_caps?" + targetOptions + "&" + params(map[string]string{
		"fields": strings.Join(fields, ","), "include_unmapped": "true",
	})
	if err := request(ctx, c.do, http.MethodGet, path, nil, &caps); err != nil {
		return backend.EvidenceUnavailable, "producer field capabilities could not be read"
	}
	if len(caps.Failures) != 0 || caps.TimedOut || (caps.Shards != nil && !caps.Shards.complete()) ||
		!slices.Equal(sorted(caps.Indices), src.indices) {
		return backend.EvidenceIncomplete, "producer field capabilities did not cover every index"
	}
	for _, field := range fields {
		// OpenSearch field caps includes object and nested ancestors of each
		// requested field. A nested leaf cannot be measured on root documents.
		for end := strings.LastIndexByte(field, '.'); end > 0; end = strings.LastIndexByte(field[:end], '.') {
			if _, nested := caps.Fields[field[:end]]["nested"]; nested {
				return backend.EvidenceIncomplete, "producer field is nested below the event document"
			}
		}
		_, isIdentity := checks.identity[field]
		types := caps.Fields[field]
		var covered []string
		for typ, cap := range types {
			if typ == "derived" {
				return backend.EvidenceIncomplete, "producer field is computed at query time"
			}
			if typ == "unmapped" || !cap.Searchable || len(cap.NonSearchableIndices) != 0 {
				return backend.EvidenceIncomplete, "producer field is not searchable across the source"
			}
			switch {
			case field == clockField && ((typ != "date" && typ != "date_nanos") || !cap.Aggregatable || len(cap.NonAggregatable) != 0):
				return backend.EvidenceIncomplete, "producer timestamp is not a searchable, aggregatable date across the source"
			case isIdentity && !isKeyword(typ):
				return backend.EvidenceIncomplete, "producer identity is not a keyword across the source"
			case isIdentity && checks.sample != nil && (!cap.Aggregatable || len(cap.NonAggregatable) != 0):
				return backend.EvidenceIncomplete, "feed identity is not aggregatable across the source"
			}
			if len(types) == 1 && cap.Indices == nil {
				covered = caps.Indices
			} else {
				covered = append(covered, cap.Indices...)
			}
		}
		if !slices.Equal(sorted(covered), src.indices) {
			return backend.EvidenceIncomplete, "producer field is not mapped across the source"
		}
	}

	if c.openSearch {
		return readOpenSearchFieldMappings(ctx, c.do, src, fields, checks)
	}
	return readIndexMappings(ctx, c.do, src, fields, checks)
}

func readIndexMappings(ctx context.Context, do requester, src target, fields []string, checks mappingChecks) (backend.EvidenceStatus, string) {
	// Elasticsearch field caps groups runtime and physical fields by type
	// and does not expose keyword normalizers.
	var mappings map[string]struct {
		Mapping fieldMapping `json:"mappings"`
	}
	path := "/" + src.name + "/_mapping?" + targetOptions + "&" + params(map[string]string{"filter_path": mappingFilter(fields, checks)})
	if err := request(ctx, do, http.MethodGet, path, nil, &mappings); err != nil {
		return backend.EvidenceUnavailable, "producer field mappings could not be read"
	}
	if len(mappings) != len(src.indices) {
		return backend.EvidenceIncomplete, "producer field mappings did not cover every index"
	}
	for _, index := range src.indices {
		mapping := mappings[index].Mapping
		for _, field := range fields {
			if hasRuntimeField(mapping, field) {
				return backend.EvidenceIncomplete, "producer field is computed at query time"
			}
			if detail := checks.validateMapping(physicalField(mapping, field), field); detail != "" {
				return backend.EvidenceIncomplete, detail
			}
		}
	}
	return backend.EvidenceAssessed, ""
}

func (checks mappingChecks) validateMapping(definition fieldMapping, field string) string {
	literal, isIdentity := checks.identity[field]
	nullValue, _ := definition.NullValue.(string)
	switch {
	case definition.Type == "" || definition.Type == "alias" || definition.Type == "nested" || definition.Type == "object":
		return "producer field is not a physically mapped field on the event document"
	case definition.Type == "derived":
		return "producer field is computed at query time"
	case checks.sample != nil && definition.Script != nil:
		return fmt.Sprintf("feed sampling requires %s mappings without an index-time script", field)
	case checks.sample != nil && definition.NullValue != nil:
		return fmt.Sprintf("feed sampling requires %s mappings without null_value substitution", field)
	case isIdentity && (!isKeyword(definition.Type) || definition.Normalizer != nil ||
		(literal != "" && nullValue == literal) || exceedsIgnoreAbove(literal, definition.IgnoreAbove)):
		return "producer identity is not an exact searchable keyword"
	case field == clockField && definition.Type != "date" && definition.Type != "date_nanos":
		return "producer timestamp is not a physically mapped date"
	}
	if checks.sample != nil && isIdentity && definition.IgnoreAbove != nil &&
		(checks.sample.ignoreAbove == nil || *definition.IgnoreAbove < *checks.sample.ignoreAbove) {
		checks.sample.ignoreAbove = definition.IgnoreAbove
	}
	return ""
}

func exceedsIgnoreAbove(value string, limit *int) bool {
	return limit != nil && len(utf16.Encode([]rune(value))) > *limit
}

func sorted(values []string) []string {
	values = slices.Clone(values)
	slices.Sort(values)
	return values
}

func isKeyword(typ string) bool {
	return typ == "keyword" || typ == "constant_keyword"
}

func mappingFilter(fields []string, checks mappingChecks) string {
	var paths []string
	for _, field := range fields {
		addField := func(path string) {
			paths = append(paths, path+".type")
			if _, isIdentity := checks.identity[field]; isIdentity {
				paths = append(paths, path+".normalizer", path+".ignore_above", path+".null_value")
			} else if checks.sample != nil {
				paths = append(paths, path+".null_value")
			}
			if checks.sample != nil {
				// Script metadata identifies a scripted mapping without reading its source.
				paths = append(paths, path+".script.lang", path+".script.id")
			}
		}
		base := "*.mappings.properties."
		remaining := field
		for {
			// Mapping keys with dots can be literal under subobjects:false.
			addField(base + strings.ReplaceAll(remaining, ".", "\\."))

			parent, rest, found := strings.Cut(remaining, ".")
			if !found {
				break
			}
			paths = append(paths, base+parent+".type")
			addField(base + parent + ".fields." + strings.ReplaceAll(rest, ".", "\\."))
			base += parent + ".properties."
			remaining = rest
		}
		for end := len(field); end > 0; end = strings.LastIndexByte(field[:end], '.') {
			paths = append(paths, "*.mappings.runtime."+strings.ReplaceAll(field[:end], ".", "\\.")+".type")
		}
	}
	return strings.Join(paths, ",")
}

func hasRuntimeField(mapping fieldMapping, field string) bool {
	// A composite runtime field can expose children under its own name.
	for end := len(field); end > 0; end = strings.LastIndexByte(field[:end], '.') {
		if _, found := mapping.Runtime[field[:end]]; found {
			return true
		}
	}
	return false
}

func physicalField(mapping fieldMapping, field string) fieldMapping {
	if leaf, ok := mapping.Properties[field]; ok {
		return leaf
	}
	if leaf, ok := mapping.Fields[field]; ok {
		return leaf
	}
	parent, rest, found := strings.Cut(field, ".")
	if node, ok := mapping.Properties[parent]; found && ok && node.Type != "nested" {
		return physicalField(node, rest)
	}
	return fieldMapping{}
}
