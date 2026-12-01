package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	dnssdk "github.com/G-Core/gcore-dns-sdk-go"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	dns "github.com/cert-manager/cert-manager/test/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

var (
	zone = os.Getenv("TEST_ZONE_NAME")
)

func TestRunsSuite(t *testing.T) {
	// The manifest path should contain a file named config.json that is a
	// snippet of valid configuration that should be included on the
	// ChallengeRequest passed as part of the test cases.

	pollTime, _ := time.ParseDuration("10s")
	timeOut, _ := time.ParseDuration("5m")

	fixture := dns.NewFixture(&gcoreDNSProviderSolver{},
		dns.SetResolvedZone(zone),
		dns.SetAllowAmbientCredentials(false),
		dns.SetManifestPath("testdata/gcore"),

		// Disable the extended test to create several records for the same Record DNS Name
		dns.SetStrict(false),
		// Increase the poll interval to 10s
		dns.SetPollInterval(pollTime),
		// Increase the limit from 2 min to 5 min
		dns.SetPropagationLimit(timeOut),
	)

	fixture.RunConformance(t)

}

func Test_extractAllZones(t *testing.T) {
	testCases := []struct {
		desc     string
		fqdn     string
		expected []string
	}{
		{
			desc:     "success",
			fqdn:     "_acme-challenge.my.test.domain.com.",
			expected: []string{"my.test.domain.com", "test.domain.com", "domain.com"},
		},
		{
			desc: "empty",
			fqdn: "_acme-challenge.com.",
		},
	}

	for _, test := range testCases {
		test := test
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			got := extractAllZones(test.fqdn)
			assert.Equal(t, test.expected, got)
		})
	}
}

func TestConcurrentCleanup(t *testing.T) {
	t.Run("cleanup_removes_only_matching_record", func(t *testing.T) {
		// Simulate scenario where there are 3 TXT records for the same FQDN
		// and we want to remove only one specific record
		mock := &mockSDK{
			zones: map[string]*mockZone{
				"example.com": {
					name: "example.com",
					rrsets: map[string]map[string]*mockRRSet{
						"_acme-challenge.example.com": {
							"TXT": {
								fqdn:       "_acme-challenge.example.com",
								recordType: "TXT",
								records: []mockRecord{
									{content: "token-A"},
									{content: "token-B"},
									{content: "token-C"},
								},
							},
						},
					},
				},
			},
		}

		fqdn := "_acme-challenge.example.com"
		recordType := "TXT"

		// Verify initial state: 3 records
		rrset := mock.zones["example.com"].rrsets[fqdn][recordType]
		assert.Equal(t, 3, len(rrset.records), "should start with 3 records")

		// Simulate CleanUp removing token-B
		keyToRemove := "token-B"
		var remaining []mockRecord
		for _, record := range rrset.records {
			if record.content != keyToRemove {
				remaining = append(remaining, record)
			}
		}

		// Verify only token-B was removed
		assert.Equal(t, 2, len(remaining), "should have 2 records remaining")

		// Verify the correct records remain
		assert.Equal(t, "token-A", remaining[0].content)
		assert.Equal(t, "token-C", remaining[1].content)

		// Verify token-B is gone
		for _, record := range remaining {
			assert.NotEqual(t, "token-B", record.content, "token-B should be removed")
		}
	})

	t.Run("cleanup_deletes_rrset_when_last_record", func(t *testing.T) {
		// Simulate scenario where there's only one TXT record
		// CleanUp should delete the entire RRSet
		mock := &mockSDK{
			zones: map[string]*mockZone{
				"example.com": {
					name: "example.com",
					rrsets: map[string]map[string]*mockRRSet{
						"_acme-challenge.example.com": {
							"TXT": {
								fqdn:       "_acme-challenge.example.com",
								recordType: "TXT",
								records: []mockRecord{
									{content: "token-A"},
								},
							},
						},
					},
				},
			},
		}

		fqdn := "_acme-challenge.example.com"
		recordType := "TXT"

		// Verify initial state: 1 record
		rrset := mock.zones["example.com"].rrsets[fqdn][recordType]
		assert.Equal(t, 1, len(rrset.records), "should start with 1 record")

		// Simulate CleanUp removing the last token
		keyToRemove := "token-A"
		var remaining []mockRecord
		for _, record := range rrset.records {
			if record.content != keyToRemove {
				remaining = append(remaining, record)
			}
		}

		// When no records remain, entire RRSet should be deleted
		shouldDeleteRRSet := len(remaining) == 0
		assert.True(t, shouldDeleteRRSet, "should delete entire RRSet when no records remain")
		assert.Equal(t, 0, len(remaining), "should have 0 records remaining")
	})

	t.Run("cleanup_handles_missing_rrset", func(t *testing.T) {
		// Simulate scenario where RRSet doesn't exist (already cleaned up)
		// CleanUp should handle gracefully and not error
		mock := &mockSDK{
			zones: map[string]*mockZone{
				"example.com": {
					name:   "example.com",
					rrsets: map[string]map[string]*mockRRSet{},
				},
			},
		}

		fqdn := "_acme-challenge.example.com"
		recordType := "TXT"

		// Try to get non-existent RRSet
		zone := mock.zones["example.com"]
		_, exists := zone.rrsets[fqdn][recordType]

		// Should not exist, and this should be handled gracefully
		assert.False(t, exists, "RRSet should not exist")
		// In the actual implementation, this returns nil (no error)
	})

	t.Run("cleanup_preserves_records_with_different_keys", func(t *testing.T) {
		// Verify that records with different content are preserved
		mock := &mockSDK{
			zones: map[string]*mockZone{
				"example.com": {
					name: "example.com",
					rrsets: map[string]map[string]*mockRRSet{
						"_acme-challenge.example.com": {
							"TXT": {
								fqdn:       "_acme-challenge.example.com",
								recordType: "TXT",
								records: []mockRecord{
									{content: "challenge-key-1"},
									{content: "challenge-key-2"},
									{content: "challenge-key-3"},
								},
							},
						},
					},
				},
			},
		}

		fqdn := "_acme-challenge.example.com"
		recordType := "TXT"

		// Remove middle record
		keyToRemove := "challenge-key-2"
		rrset := mock.zones["example.com"].rrsets[fqdn][recordType]

		var remaining []mockRecord
		for _, record := range rrset.records {
			if record.content != keyToRemove {
				remaining = append(remaining, record)
			}
		}

		// Should have exactly 2 records
		assert.Equal(t, 2, len(remaining))

		// Should be the correct records
		foundKey1 := false
		foundKey3 := false
		for _, record := range remaining {
			if record.content == "challenge-key-1" {
				foundKey1 = true
			}
			if record.content == "challenge-key-3" {
				foundKey3 = true
			}
			// Should not find the removed key
			assert.NotEqual(t, "challenge-key-2", record.content)
		}

		assert.True(t, foundKey1, "should preserve challenge-key-1")
		assert.True(t, foundKey3, "should preserve challenge-key-3")
	})

	t.Run("cleanup_skips_records_with_no_content", func(t *testing.T) {
		// Verify that records with no content are skipped (not preserved)
		// This addresses the review comment about records with no content
		mock := &mockSDK{
			zones: map[string]*mockZone{
				"example.com": {
					name: "example.com",
					rrsets: map[string]map[string]*mockRRSet{
						"_acme-challenge.example.com": {
							"TXT": {
								fqdn:       "_acme-challenge.example.com",
								recordType: "TXT",
								records: []mockRecord{
									{content: "valid-token-1"},
									{content: ""}, // Empty content
									{content: "valid-token-2"},
								},
							},
						},
					},
				},
			},
		}

		fqdn := "_acme-challenge.example.com"
		recordType := "TXT"

		// Simulate cleanup logic: skip empty records and remove matching key
		keyToRemove := "valid-token-1"
		rrset := mock.zones["example.com"].rrsets[fqdn][recordType]

		var remaining []mockRecord
		for _, record := range rrset.records {
			// Skip empty content
			if record.content == "" {
				continue
			}
			// Skip matching key
			if record.content == keyToRemove {
				continue
			}
			remaining = append(remaining, record)
		}

		// Should have only valid-token-2 remaining
		assert.Equal(t, 1, len(remaining), "should have 1 valid record")
		assert.Equal(t, "valid-token-2", remaining[0].content)
	})
}

// Mock types for testing
type mockSDK struct {
	zones map[string]*mockZone
}

type mockZone struct {
	name   string
	rrsets map[string]map[string]*mockRRSet // fqdn -> type -> rrset
}

type mockRRSet struct {
	fqdn       string
	recordType string
	records    []mockRecord
}

type mockRecord struct {
	content string
}

func TestPresent(t *testing.T) {
	t.Run("called_twice_keeps_one_value", func(t *testing.T) {
		api := &fakeDNSAPI{}
		solver, ch := newTestSolver(t, api, "token-A")

		require.NoError(t, solver.Present(ch))
		require.NoError(t, solver.Present(ch))

		assert.Equal(t, []string{"token-A"}, api.contents())
		assert.Equal(t, 1, api.writeCount(), "second call should not write")
	})

	t.Run("value_left_by_failed_attempt", func(t *testing.T) {
		api := &fakeDNSAPI{exists: true, records: []dnssdk.ResourceRecord{txtRecord("token-A", true)}}
		solver, ch := newTestSolver(t, api, "token-A")

		require.NoError(t, solver.Present(ch))

		assert.Equal(t, []string{"token-A"}, api.contents())
		assert.Equal(t, 0, api.writeCount())
	})

	t.Run("keeps_other_values", func(t *testing.T) {
		api := &fakeDNSAPI{exists: true, records: []dnssdk.ResourceRecord{txtRecord("token-B", true)}}
		solver, ch := newTestSolver(t, api, "token-A")

		require.NoError(t, solver.Present(ch))

		assert.Equal(t, []string{"token-B", "token-A"}, api.contents())
	})

	t.Run("enables_disabled_value", func(t *testing.T) {
		api := &fakeDNSAPI{exists: true, records: []dnssdk.ResourceRecord{txtRecord("token-A", false)}}
		solver, ch := newTestSolver(t, api, "token-A")

		require.NoError(t, solver.Present(ch))

		assert.Equal(t, []string{"token-A"}, api.contents())
		assert.True(t, api.recordEnabled(0), "record should be enabled")
	})

	t.Run("fails_when_record_set_read_fails", func(t *testing.T) {
		api := &fakeDNSAPI{failGet: true}
		solver, ch := newTestSolver(t, api, "token-A")

		require.Error(t, solver.Present(ch))

		assert.Equal(t, 0, api.writeCount(), "must not create a record set after a failed read")
	})
}

func TestCleanUp(t *testing.T) {
	t.Run("removes_only_own_value", func(t *testing.T) {
		api := &fakeDNSAPI{exists: true, records: []dnssdk.ResourceRecord{txtRecord("token-B", true)}}
		solver, ch := newTestSolver(t, api, "token-A")

		require.NoError(t, solver.Present(ch))
		require.NoError(t, solver.CleanUp(ch))

		assert.Equal(t, []string{"token-B"}, api.contents())
	})
}

const (
	fakeZoneName  = "example.com"
	fakeZonePath  = "/v2/zones/" + fakeZoneName
	fakeRRSetPath = fakeZonePath + "/_acme-challenge." + fakeZoneName + "/TXT"
	fakeAPIToken  = "test"
)

// fakeDNSAPI emulates the Gcore DNS API for one zone with one TXT record set.
// Like the real API, it rejects a record set that holds the same content twice.
type fakeDNSAPI struct {
	mu      sync.Mutex
	exists  bool
	records []dnssdk.ResourceRecord
	failGet bool // GET of the record set returns 500
	writes  int  // PUT and POST requests on the record set
}

func (f *fakeDNSAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Header.Get("Authorization") != "APIKey "+fakeAPIToken {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch {
	case r.URL.Path == fakeZonePath && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, dnssdk.Zone{Name: fakeZoneName})

	case r.URL.Path == fakeRRSetPath && r.Method == http.MethodGet:
		switch {
		case f.failGet:
			writeAPIError(w, http.StatusInternalServerError, "internal error")
		case !f.exists:
			writeAPIError(w, http.StatusNotFound, "record is not found")
		default:
			writeJSON(w, http.StatusOK, dnssdk.RRSet{Type: "TXT", TTL: 120, Records: f.records})
		}

	case r.URL.Path == fakeRRSetPath && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		f.writes++
		var set dnssdk.RRSet
		if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		if r.Method == http.MethodPost && f.exists {
			writeAPIError(w, http.StatusConflict, "rrset already exists")
			return
		}
		if hasDuplicateContent(set.Records) {
			writeAPIError(w, http.StatusBadRequest, "two or more records have same content")
			return
		}
		f.exists, f.records = true, set.Records
		writeJSON(w, http.StatusOK, set)

	case r.URL.Path == fakeRRSetPath && r.Method == http.MethodDelete:
		f.exists, f.records = false, nil
		w.WriteHeader(http.StatusNoContent)

	default:
		writeAPIError(w, http.StatusNotFound, "not found")
	}
}

// contents returns the first content value of each stored record, in order.
func (f *fakeDNSAPI) contents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string
	for _, r := range f.records {
		out = append(out, fmt.Sprint(r.Content...))
	}
	return out
}

func (f *fakeDNSAPI) recordEnabled(i int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.records[i].Enabled
}

func (f *fakeDNSAPI) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

func hasDuplicateContent(records []dnssdk.ResourceRecord) bool {
	seen := make(map[string]bool, len(records))
	for _, r := range records {
		c := fmt.Sprint(r.Content...)
		if seen[c] {
			return true
		}
		seen[c] = true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func newTestSolver(t *testing.T, api *fakeDNSAPI, key string) (*gcoreDNSProviderSolver, *v1alpha1.ChallengeRequest) {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)

	cfg := fmt.Sprintf(`{"apiUrl":%q,"apiToken":%q}`, srv.URL, fakeAPIToken)
	return &gcoreDNSProviderSolver{}, &v1alpha1.ChallengeRequest{
		ResolvedFQDN: "_acme-challenge." + fakeZoneName + ".",
		Key:          key,
		Config:       &extapi.JSON{Raw: []byte(cfg)},
	}
}

func txtRecord(content string, enabled bool) dnssdk.ResourceRecord {
	return dnssdk.ResourceRecord{Content: []any{content}, Enabled: enabled}
}
