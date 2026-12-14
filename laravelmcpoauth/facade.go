package laravelmcpoauth

import (
	"context"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
)

// Connection describes a current or recently revoked connection.
type Connection struct {
	// ID is the grant ID.
	ID string
	// AppName is the verified name or the registration's display host.
	AppName string
	// Family is the classification recorded at approval.
	Family string
	// Scopes are the permissions approved by the account.
	Scopes []string
	// Verified reports whether the registration identifies a known client.
	Verified bool
	// CreatedAt records when the account approved the connection.
	CreatedAt *time.Time
	// LastUsedAt records recent use.
	LastUsedAt *time.Time
	// RevokedAt records when the connection was revoked, if any.
	RevokedAt *time.Time
}

// Connections lists an account's current and recently revoked connections.
func Connections(ctx context.Context, user auth.Authenticatable) ([]Connection, error) {
	s := serviceFrom(ctx)
	key, err := s.store.userKey(user.AuthIdentifier())
	if err != nil {
		return nil, err
	}
	grants, err := readRows(ctx, s.store.table(grantsTable).WhereEq("user_id", key).OrderByDesc("id"), grantProjection)
	if err != nil {
		return nil, err
	}
	connections := make([]Connection, 0, len(grants))
	clients := make(map[string]*Client)
	for _, grant := range grants {
		client, loaded := clients[grant.ClientID]
		if !loaded {
			client, err = readOne(ctx, s.store.row(clientsTable, grant.ClientID), clientProjection)
			if err != nil {
				return nil, err
			}
			clients[grant.ClientID] = client
		}
		if client != nil {
			name, verified := connectionName(*client, s.registry.known)
			connections = append(connections, Connection{ID: grant.ID, AppName: name, Family: grant.Family,
				Scopes: grant.Scopes, Verified: verified, CreatedAt: grant.CreatedAt,
				LastUsedAt: grant.LastUsedAt, RevokedAt: grant.RevokedAt})
		}
	}
	return connections, nil
}

func connectionName(client Client, known []mcpoauth.KnownClient) (string, bool) {
	for _, definition := range known {
		verified := len(client.RedirectURIs) > 0
		for _, redirect := range client.RedirectURIs {
			if mcpoauth.IdentifyClient(client.ClientID, "", redirect, []mcpoauth.KnownClient{definition}, nil).Kind != mcpoauth.VerdictVerified {
				verified = false
				break
			}
		}
		if verified {
			return definition.Name, true
		}
	}
	if client.Registration == "cimd" {
		if host := mcpoauth.DisplayHost(client.ClientID); host != "" {
			return host, false
		}
	}
	host := ""
	for _, redirect := range client.RedirectURIs {
		current := mcpoauth.DisplayHost(redirect)
		if current == "" {
			continue
		}
		if host != "" && current != host {
			return "Unverified app", false
		}
		host = current
	}
	if host == "" {
		host = "Unverified app"
	}
	return host, false
}

// Revoke disconnects an active grant owned by user and revokes its tokens.
func Revoke(ctx context.Context, grantID string, user auth.Authenticatable) (bool, error) {
	return serviceFrom(ctx).store.revoke(ctx, grantID, user.AuthIdentifier(), date.Now(ctx))
}

// RevokeAll revokes every active grant for user and returns the count.
func RevokeAll(ctx context.Context, user auth.Authenticatable) (int, error) {
	return serviceFrom(ctx).store.revokeAll(ctx, user.AuthIdentifier(), date.Now(ctx))
}

type clientCount struct {
	client Client
	grants int
}

func (s store) clientCounts(ctx context.Context) ([]clientCount, error) {
	ctx = db.Writer(ctx)
	clients, err := readRows(ctx, s.table(clientsTable).OrderBy("client_id"), clientProjection)
	if err != nil {
		return nil, err
	}
	counts := make([]clientCount, 0, len(clients))
	for _, client := range clients {
		grants, err := s.table(grantsTable).WhereEq("mcp_oauth_client_id", client.ID).Count(ctx)
		if err != nil {
			return nil, err
		}
		counts = append(counts, clientCount{client, grants})
	}
	return counts, nil
}
