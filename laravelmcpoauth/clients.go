package laravelmcpoauth

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
)

// ClientRegistry resolves stored clients and refreshes CIMD registrations.
type ClientRegistry struct {
	store     store
	known     []mcpoauth.KnownClient
	documents mcpoauth.DocumentFetcher
}

// Resolve returns a registration with usable callbacks, or nil for an unknown or invalid client.
func (r *ClientRegistry) Resolve(ctx context.Context, id string) (*Client, error) {
	if !mcpoauth.ValidClientID(id) {
		return nil, nil
	}
	if !mcpoauth.IsDocumentURL(id) {
		client, err := r.store.findClient(ctx, id)
		if client != nil && client.Registration != "dcr" {
			return nil, nil
		}
		return client, err
	}
	cfg := r.store.config
	if !cfg.ClientMetadataDocuments {
		return nil, nil
	}
	cached, err := r.store.findClient(ctx, id)
	if err != nil {
		return nil, err
	}
	if cached != nil {
		if cached.Registration != "cimd" {
			return nil, nil
		}
		if freshMetadata(cached, date.Now(ctx), cfg.MetadataCacheHours) {
			return usableClient(cached), nil
		}
	}

	key := "mcp-oauth:" + cfg.TablePrefix + ":cimd:" + mcpoauth.DigestToken(id).Hex()
	lock := cache.From(ctx).Lock(key, 15*time.Second)
	var result *Client
	acquired, err := lock.Run(ctx, func(ctx context.Context) error {
		var err error
		result, err = r.fetchAndStore(ctx, id)
		return err
	})
	if err != nil || acquired {
		return result, err
	}
	stale, err := r.usableStale(ctx, id)
	if stale == nil && err == nil {
		err = errors.New("OAuth metadata refresh is in progress")
	}
	return stale, err
}

func (r *ClientRegistry) usableStale(ctx context.Context, id string) (*Client, error) {
	client, err := r.store.findClient(ctx, id)
	if err != nil || client == nil || client.Registration != "cimd" ||
		!freshMetadata(client, date.Now(ctx), r.store.config.MetadataMaxStaleHours) {
		return nil, err
	}
	return usableClient(client), nil
}

func (r *ClientRegistry) fetchAndStore(ctx context.Context, id string) (*Client, error) {
	observed, err := r.store.findClient(ctx, id)
	if err != nil {
		return nil, err
	}
	if observed != nil {
		if observed.Registration != "cimd" {
			return nil, nil
		}
		if freshMetadata(observed, date.Now(ctx), r.store.config.MetadataCacheHours) {
			return usableClient(observed), nil
		}
	}
	raw, err := r.documents.Get(ctx, id)
	if errors.Is(err, mcpoauth.ErrFetchTransient) {
		return r.usableStale(ctx, id)
	}
	now := date.Now(ctx)
	if err != nil {
		return nil, r.store.invalidateCIMDClient(ctx, id, now)
	}
	doc, err := mcpoauth.ParseClientDocument(id, raw)
	if err != nil || removedCallback(observed, doc.RedirectURIs) {
		return nil, r.store.invalidateCIMDClient(ctx, id, now)
	}
	result, err := r.store.refreshCIMDClient(ctx, observed, ClientMetadata{
		ClientID: id, Name: doc.ClientName, ClientURI: doc.ClientURI, LogoURI: doc.LogoURI,
		RedirectURIs: doc.RedirectURIs, Family: mcpoauth.ClientFamily(id, "", r.known),
	}, now)
	return usableClient(result), err
}

func removedCallback(observed *Client, callbacks []string) bool {
	if observed == nil {
		return false
	}
	for _, old := range observed.RedirectURIs {
		if !slices.ContainsFunc(callbacks, func(current string) bool { return mcpoauth.MatchRedirectURI(current, old) }) {
			return true
		}
	}
	return false
}

func freshMetadata(client *Client, now time.Time, hours int) bool {
	if client.MetadataFetchedAt == nil {
		return false
	}
	age := now.Sub(*client.MetadataFetchedAt)
	return (age >= -time.Second || len(client.RedirectURIs) == 0) && age < time.Duration(hours)*time.Hour
}

func usableClient(client *Client) *Client {
	if client != nil && len(client.RedirectURIs) != 0 {
		return client
	}
	return nil
}

// FakeMetadata supplies a document or fetch error when the registry uses FakeDocuments.
func (r *ClientRegistry) FakeMetadata(url string, document []byte, err error) bool {
	fake, ok := r.documents.(*mcpoauth.FakeDocuments)
	if ok {
		fake.Set(url, document, err)
	}
	return ok
}
