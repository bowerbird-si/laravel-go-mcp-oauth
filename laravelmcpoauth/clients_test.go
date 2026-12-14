package laravelmcpoauth

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/laraveltest"
)

const testDocumentURL = "https://client.example/oauth/metadata.json"

func TestCIMDReconcilesConcurrentCallbacksAndInvalidation(t *testing.T) {
	h := openHarness(t, "", nil)
	ctx := h.ctx
	s := serviceFrom(ctx).store
	now := date.Now(ctx).UTC().Truncate(time.Second)
	a, b, c := "https://client.example/a", "https://client.example/b", "https://client.example/c"
	old, err := s.refreshCIMDClient(ctx, nil, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{b, a}, Family: "other",
	}, now)
	if err != nil || old == nil {
		t.Fatalf("initial registration: %v", err)
	}

	// Both fetches observed the same version. The first can replace the
	// callbacks and the second must intersect with the newly stored order.
	first, err := s.refreshCIMDClient(ctx, old, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{b, c, a}, Family: "other",
	}, now)
	if err != nil || first == nil {
		t.Fatalf("first superseding fetch: %v", err)
	}
	second, err := s.refreshCIMDClient(ctx, old, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{a, b}, Family: "other",
	}, now)
	if err != nil || second == nil || !slices.Equal(second.RedirectURIs, []string{b, a}) ||
		!second.MetadataFetchedAt.After(*first.MetadataFetchedAt) {
		t.Fatalf("concurrent metadata did not preserve intersection or advance its version: %v", err)
	}

	positive := func(observed *Client, id string) error {
		_, err := s.refreshCIMDClient(ctx, observed, ClientMetadata{
			ClientID: id, RedirectURIs: []string{a}, Family: "other",
		}, now)
		return err
	}
	for i, observed := range []*Client{second, nil} {
		id := testDocumentURL
		if i == 1 {
			id = "https://other.example/oauth/metadata.json"
		}
		done := make(chan error, 2)
		go func() { done <- s.invalidateCIMDClient(ctx, id, now) }()
		go func() { done <- positive(observed, id) }()
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		final, err := s.findClient(ctx, id)
		if err != nil || final == nil || len(final.RedirectURIs) != 0 {
			t.Fatalf("concurrent positive fetch overwrote invalidation: %v", err)
		}
	}
}

type fetchFunc func(context.Context, string) ([]byte, error)

func (f fetchFunc) Get(ctx context.Context, id string) ([]byte, error) { return f(ctx, id) }

func TestCIMDStaleFallbackIsCheckedAtDecision(t *testing.T) {
	var app *laraveltest.Client
	opts := appOptions(t, "http://server.example", "", WithDocuments(fetchFunc(func(_ context.Context, _ string) ([]byte, error) {
		app.Travel(2 * time.Hour)
		return nil, mcpoauth.ErrFetchTransient
	})), WithConfig(func(c *Config) {
		c.MetadataCacheHours, c.MetadataMaxStaleHours = 1, 4
	}))
	app = laraveltest.New(t, opts)
	ctx := app.Context()
	migrations, err := Migrations("mcp_")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if err := m.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	start := app.FreezeSecond().Now()
	registry := &serviceFrom(ctx).registry
	_, err = registry.store.refreshCIMDClient(ctx, nil, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{testCallback}, Family: "other",
	}, start)
	if err != nil {
		t.Fatal(err)
	}
	app.TravelTo(start.Add(90 * time.Minute))
	if fallback, err := registry.Resolve(ctx, testDocumentURL); fallback == nil || err != nil {
		t.Fatalf("usable stale metadata not returned: %v", err)
	}
	app.TravelTo(start.Add(3 * time.Hour))
	if fallback, err := registry.Resolve(ctx, testDocumentURL); fallback != nil || err != nil {
		t.Fatalf("metadata became too old during fetch but remained usable: %v", err)
	}

	key := "mcp-oauth:mcp_:cimd:" + mcpoauth.DigestToken(testDocumentURL).Hex()
	lock := cache.From(ctx).Lock(key, 15*time.Second)
	got, err := lock.Acquire(ctx)
	if !got || err != nil {
		t.Fatalf("lock acquisition failed: %v", err)
	}
	defer lock.Release(ctx)
	if fallback, err := registry.Resolve(ctx, testDocumentURL); fallback != nil || err == nil {
		t.Fatal("lock contention accepted metadata past maximum stale age")
	}
}

func TestCIMDRemovalWritesAnInvalidationMarkerAndPrunesIt(t *testing.T) {
	h := openHarness(t, "", nil, WithConfig(func(c *Config) {
		c.MetadataCacheHours, c.MetadataMaxStaleHours = 1, 4
	}))
	ctx := h.ctx
	f := Testing(ctx)
	now := date.Now(ctx)
	registry := &f.service.registry
	stored, err := registry.store.refreshCIMDClient(ctx, nil, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{testCallback, "https://client.example/removed"}, Family: "other",
	}, now.Add(-2*time.Hour))
	if err != nil || stored == nil {
		t.Fatalf("stored document fixture: %v", err)
	}
	if err := f.FakeMetadata(testDocumentURL, []byte(fmt.Sprintf(`{"client_id":%q,"redirect_uris":[%q]}`, testDocumentURL, testCallback))); err != nil {
		t.Fatal(err)
	}
	if client, err := registry.Resolve(ctx, testDocumentURL); client != nil || err != nil {
		t.Fatalf("callback removal was not refused: %v", err)
	}
	marker, err := registry.store.findClient(ctx, testDocumentURL)
	if err != nil || marker == nil || marker.ID != stored.ID || len(marker.RedirectURIs) != 0 {
		t.Fatalf("callback removal did not write marker: %v", err)
	}
	if client, err := registry.Resolve(ctx, testDocumentURL); client != nil || err != nil {
		t.Fatalf("fresh invalidation marker was not respected: %v", err)
	}
	counts, err := registry.store.prune(ctx, now.Add(6*time.Hour))
	if err != nil || counts.clients != 1 {
		t.Fatalf("unused CIMD marker was not pruned: %+v / %v", counts, err)
	}
}

func TestCIMDPositiveRaceWithDisjointCallbacksWritesMarker(t *testing.T) {
	h := openHarness(t, "", nil)
	ctx := h.ctx
	registry := &serviceFrom(ctx).registry
	s := registry.store
	now := date.Now(ctx)
	metadata := func(callback string) ClientMetadata {
		return ClientMetadata{ClientID: testDocumentURL, RedirectURIs: []string{callback}, Family: "other"}
	}
	observed, err := s.refreshCIMDClient(ctx, nil, metadata(testCallback), now)
	if err != nil || observed == nil {
		t.Fatalf("seed metadata: %v", err)
	}
	first, err := s.refreshCIMDClient(ctx, observed, metadata("https://client.example/first"), now)
	if err != nil || first == nil {
		t.Fatalf("first positive refresh: %v", err)
	}
	// The second positive fetch started with the same observation as the first.
	second, err := s.refreshCIMDClient(ctx, observed, metadata("https://client.example/second"), now)
	if err != nil || second == nil || second.ID != first.ID || len(second.RedirectURIs) != 0 ||
		!second.MetadataFetchedAt.After(*first.MetadataFetchedAt) {
		t.Fatalf("disjoint callbacks did not produce an invalidation marker: %v", err)
	}
	if client, err := registry.Resolve(ctx, testDocumentURL); client != nil || err != nil {
		t.Fatalf("registry served an invalidation marker: %v", err)
	}
}

func TestCIMDUnsupportedTransferEncodingInvalidatesStaleClient(t *testing.T) {
	h := openHarness(t, "", nil, WithConfig(func(c *Config) {
		c.MetadataCacheHours, c.MetadataMaxStaleHours = 1, 4
	}), WithDocuments(fetchFunc(func(_ context.Context, id string) ([]byte, error) {
		if id != testDocumentURL {
			t.Errorf("unexpected fetch for %q", id)
		}
		// The wire tests verify this classification for unsupported transfer encodings.
		return nil, mcpoauth.ErrFetchPermanent
	})))
	ctx := h.ctx
	registry := &serviceFrom(ctx).registry
	now := date.Now(ctx)
	positive, err := registry.store.refreshCIMDClient(ctx, nil, ClientMetadata{
		ClientID: testDocumentURL, RedirectURIs: []string{testCallback}, Family: "other",
	}, now.Add(-2*time.Hour))
	if err != nil || positive == nil {
		t.Fatalf("seed stale metadata: %v", err)
	}
	if stale, err := registry.usableStale(ctx, testDocumentURL); stale == nil || err != nil {
		t.Fatalf("test fixture was not eligible for stale fallback: %v", err)
	}
	if client, err := registry.Resolve(ctx, testDocumentURL); client != nil || err != nil {
		t.Fatalf("permanent framing error returned a stale client: %v", err)
	}
	marker, err := registry.store.findClient(ctx, testDocumentURL)
	if err != nil || marker == nil || marker.ID != positive.ID || len(marker.RedirectURIs) != 0 {
		t.Fatalf("permanent framing error did not invalidate the cached client: %v", err)
	}
}
