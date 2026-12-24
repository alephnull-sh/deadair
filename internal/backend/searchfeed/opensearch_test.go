package searchfeed_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/alephnull-sh/deadair/internal/backend"
	"github.com/alephnull-sh/deadair/internal/backend/opensearch"
)

func TestOpenSearchStrictSchemaWithReadPermissions(t *testing.T) {
	for _, tt := range []struct {
		name      string
		fixture   feedFixture
		freshness backend.EvidenceStatus
		presence  backend.EvidenceStatus
		searches  int
	}{
		{"nested identity", feedFixture{nested: true}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0},
		{"normalized identity", feedFixture{hostMapping: `"normalizer":"lowercase"`}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0},
		{"derived identity", feedFixture{hostType: "derived"}, backend.EvidenceIncomplete, backend.EvidenceIncomplete, 0},
		{"derived presence", feedFixture{presenceType: "derived"}, backend.EvidenceAssessed, backend.EvidenceIncomplete, 1},
		{"numeric presence", feedFixture{presenceType: "long"}, backend.EvidenceAssessed, backend.EvidenceAssessed, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := expectation()
			f := tt.fixture
			f.t, f.producer, f.openSearch, f.stream = t, p, true, true
			c := &opensearch.Client{URL: "https://search.fixture", HTTP: &http.Client{Transport: transport(f.respond)}}
			out, err := c.ProducerFreshnessEvidence(context.Background(), []backend.ProducerExpectation{p}, nil)
			if err != nil || len(out) != 1 {
				t.Fatalf("got %+v, %v", out, err)
			}
			o := out[0]
			if o.Freshness.Status != tt.freshness || o.FieldPresence == nil || o.FieldPresence.Status != tt.presence || f.searches != tt.searches {
				t.Fatalf("freshness %+v, presence %+v, searches %d", o.Freshness, o.FieldPresence, f.searches)
			}
		})
	}
}

func (f *feedFixture) respondOpenSearchMappings(req *http.Request, indices []string) (*http.Response, error) {
	f.t.Helper()
	if !f.openSearch {
		f.t.Fatal("unexpected OpenSearch field mapping endpoint")
	}
	f.wantMethod(req, http.MethodGet)
	f.targetOptions(req)
	const dataset = `"event.dataset":{"full_name":"event.dataset","mapping":{"dataset":{"type":"keyword"}}}`
	const clock = `"@timestamp":{"full_name":"@timestamp","mapping":{"@timestamp":{"type":"date"}}}`
	host := `"host.name":{"full_name":"host.name","mapping":{"name":{"type":"keyword"`
	if f.hostMapping != "" {
		host += "," + f.hostMapping
	}
	host += "}}}"
	presence := `"source.ip":{"full_name":"source.ip","mapping":{"ip":{"type":"ip"}}}`
	if f.presenceType == "long" {
		presence = `"source.ip":{"full_name":"source.ip","mapping":{"ip":{"type":"long","null_value":0}}}`
	}
	fields := strings.TrimPrefix(req.URL.Path, "/"+f.producer.Source+"/_mapping/field/")
	mappings := dataset + "," + host + "," + clock
	if fields == "source.ip" {
		mappings = presence
	}
	responses := make([]string, 0, len(indices))
	for _, index := range indices {
		responses = append(responses, strconv.Quote(index)+`:{"mappings":{`+mappings+`}}`)
	}
	return fixtureResponse("{" + strings.Join(responses, ",") + "}")
}
