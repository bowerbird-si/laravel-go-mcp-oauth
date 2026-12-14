package laravelmcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/auth"
	"go.laravel.com/date"
)

// TestFixtures creates fixtures in the application's OAuth tables.
type TestFixtures struct {
	ctx     context.Context
	service *service
}

// Testing returns fixture helpers scoped to the current application.
func Testing(ctx context.Context) TestFixtures {
	return TestFixtures{ctx: ctx, service: serviceFrom(ctx)}
}

// TestingTokens contains test credentials backed by real grant and token records.
type TestingTokens struct {
	// Access is the access bearer.
	Access string
	// Refresh is the refresh bearer.
	Refresh string
	// GrantID identifies the backing grant.
	GrantID string
	// ClientID identifies the public registration.
	ClientID string
}

// String describes the fixture while redacting the credentials.
func (t TestingTokens) String() string {
	return fmt.Sprintf("TestingTokens{Access:[redacted], Refresh:[redacted], GrantID:%q, ClientID:%q}", t.GrantID, t.ClientID)
}

// GoString describes the redacted fixture for Go syntax formatting.
func (t TestingTokens) GoString() string { return t.String() }

// Registration selects a fixture's registration method.
type Registration string

const (
	// CIMD uses a client ID metadata document.
	CIMD Registration = "cimd"
	// DCR uses dynamic client registration.
	DCR Registration = "dcr"
)

// TokenFor creates a grant and credentials for the account with the default scope and offline access.
func (t TestFixtures) TokenFor(user auth.Authenticatable) (TestingTokens, error) {
	s := t.service.store
	now := date.Now(t.ctx)
	name := "Test client"
	metadata := ClientMetadata{ClientID: mcpoauth.GenerateClientID(s.config.ClientIDPrefix),
		Name: &name, RedirectURIs: []string{"https://client.example/callback"}, Family: "test-client"}
	scopes := []string{s.config.Scopes[0]}
	if scopes[0] != mcpoauth.OfflineAccess {
		scopes = append(scopes, mcpoauth.OfflineAccess)
	}
	return writeTx(t.ctx, func(ctx context.Context) (TestingTokens, error) {
		id, err := s.insertDCRClient(ctx, metadata, now)
		if err != nil {
			return TestingTokens{}, err
		}
		grant, err := s.reuseGrant(ctx, user.AuthIdentifier(), id, metadata.Family, scopes, now)
		if err != nil {
			return TestingTokens{}, err
		}
		pair, issued := newPair(s.config, scopes, now)
		if _, err := s.insertPair(ctx, grant.ID, nil, pair, now); err != nil {
			return TestingTokens{}, err
		}
		return TestingTokens{Access: issued.access.Expose(), Refresh: issued.refresh.Expose(),
			GrantID: grant.ID, ClientID: metadata.ClientID}, nil
	})
}

// Client persists validated registration metadata for a test.
func (t TestFixtures) Client(registration Registration, metadata ClientMetadata) (*Client, error) {
	s := t.service.store
	now := date.Now(t.ctx)
	switch registration {
	case CIMD:
		previous, err := s.findClient(t.ctx, metadata.ClientID)
		if err != nil {
			return nil, err
		}
		return s.refreshCIMDClient(t.ctx, previous, metadata, now)
	case DCR:
		id, err := s.insertDCRClient(t.ctx, metadata, now)
		if err != nil {
			return nil, err
		}
		return readOne(t.ctx, s.row(clientsTable, id), clientProjection)
	default:
		return nil, errors.New("unknown OAuth registration method")
	}
}

// Pending persists an approval with the configured expiration time.
func (t TestFixtures) Pending(client *Client, authorization Authorization, state *string) (string, error) {
	s := t.service.store
	now := date.Now(t.ctx)
	return s.insertPending(t.ctx, client.ID, authorization, state,
		now.Add(time.Duration(s.config.PendingTTLSeconds)*time.Second), now)
}

// FakeMetadata supplies a JSON document to the application's fake CIMD fetcher.
func (t TestFixtures) FakeMetadata(url string, document any) error {
	data, ok := document.([]byte)
	if !ok {
		var err error
		data, err = json.Marshal(document)
		if err != nil {
			return err
		}
	}
	if !t.service.registry.FakeMetadata(url, data, nil) {
		return errors.New("OAuth registry does not use a fake document fetcher")
	}
	return nil
}

// AssertRevoked returns an error unless the grant exists and was revoked.
func (t TestFixtures) AssertRevoked(grantID string) error {
	grant, err := readOne(t.ctx, t.service.store.row(grantsTable, grantID), grantProjection)
	if err != nil {
		return err
	}
	if grant == nil || grant.RevokedAt == nil {
		return errors.New("OAuth test grant was not revoked")
	}
	return nil
}
