package searchfeed

import (
	"context"
	"net/http"
	"strings"

	"github.com/alephnull-sh/deadair/internal/backend"
)

// CollectOpenSearch uses the field mappings API available to OpenSearch's
// read role. OpenSearch field capabilities supplies the parent type proof.
func CollectOpenSearch(ctx context.Context, do requester, producers []backend.ProducerExpectation) ([]backend.ProducerEvidence, error) {
	return collect(ctx, do, producers, readOpenSearchFieldMappings)
}

func readOpenSearchFieldMappings(ctx context.Context, do requester, src target, fields []string, identity map[string]string) (backend.EvidenceStatus, string) {
	type leafMapping struct {
		FullName string                  `json:"full_name"`
		Mapping  map[string]fieldMapping `json:"mapping"`
	}
	var indices map[string]struct {
		Mappings map[string]leafMapping `json:"mappings"`
	}
	path := "/" + src.name + "/_mapping/field/" + strings.Join(fields, ",") + "?" + targetOptions
	if err := request(ctx, do, http.MethodGet, path, nil, &indices); err != nil {
		return backend.EvidenceUnavailable, "producer field mappings could not be read"
	}
	if len(indices) != len(src.indices) {
		return backend.EvidenceIncomplete, "producer field mappings did not cover every index"
	}
	for _, index := range src.indices {
		for _, field := range fields {
			leaf := indices[index].Mappings[field]
			if leaf.FullName != field || len(leaf.Mapping) != 1 {
				return backend.EvidenceIncomplete, "producer field mappings did not cover every field and index"
			}
			for _, definition := range leaf.Mapping {
				if detail := validateMapping(definition, field, identity[field]); detail != "" {
					return backend.EvidenceIncomplete, detail
				}
			}
		}
	}
	return backend.EvidenceAssessed, ""
}
