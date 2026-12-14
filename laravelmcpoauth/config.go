package laravelmcpoauth

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/config"
)

// Config holds the OAuth settings loaded from the Laravel environment.
type Config struct {
	// ResourcePath identifies the protected MCP route.
	ResourcePath string
	// RoutePrefix locates the OAuth endpoints.
	RoutePrefix string
	// Scopes lists supported scopes with the default scope first.
	Scopes []string
	// DynamicRegistration enables dynamic client registration.
	DynamicRegistration bool
	// ClientMetadataDocuments enables Client ID Metadata Documents.
	ClientMetadataDocuments bool
	// AccessTokenTTLSeconds sets the access token lifetime in seconds.
	AccessTokenTTLSeconds int
	// RefreshTokenDays sets the refresh token lifetime in days.
	RefreshTokenDays int
	// RefreshGraceSeconds sets the refresh retry window in seconds.
	RefreshGraceSeconds int
	// CodeTTLSeconds sets the authorization code lifetime in seconds.
	CodeTTLSeconds int
	// PendingTTLSeconds sets the pending approval lifetime in seconds.
	PendingTTLSeconds int
	// MetadataCacheHours sets the fresh metadata lifetime in hours.
	MetadataCacheHours int
	// MetadataMaxStaleHours sets the maximum stale metadata age in hours.
	MetadataMaxStaleHours int
	// RetentionDays sets the revoked grant retention period in days.
	RetentionDays int
	// TokenPrefix prefixes issued credentials.
	TokenPrefix string
	// ClientIDPrefix prefixes dynamic client IDs.
	ClientIDPrefix string
	// TablePrefix prefixes the five OAuth tables.
	TablePrefix string
	// Migrations enables the bundled migrations.
	Migrations bool
	// SchedulePrune enables daily pruning.
	SchedulePrune bool
	// AuthorizationsPerHour limits authorization requests per hour and IP.
	AuthorizationsPerHour int
	// RegistrationsPerHour limits registrations per hour and IP.
	RegistrationsPerHour int
	// TokensPerMinute limits token and revocation requests separately per minute and IP.
	TokensPerMinute int
	// ApprovalsPerHour limits approval decisions per hour and account.
	ApprovalsPerHour int
	// UnauthorizedMessage describes a missing or invalid bearer.
	UnauthorizedMessage string
}

// DefaultConfig returns the package defaults.
func DefaultConfig() Config {
	return Config{
		ResourcePath:            "/mcp",
		RoutePrefix:             "/oauth",
		Scopes:                  []string{"mcp"},
		DynamicRegistration:     true,
		ClientMetadataDocuments: true,
		AccessTokenTTLSeconds:   3600,
		RefreshTokenDays:        180,
		RefreshGraceSeconds:     120,
		CodeTTLSeconds:          300,
		PendingTTLSeconds:       1800,
		MetadataCacheHours:      24,
		MetadataMaxStaleHours:   168,
		RetentionDays:           90,
		TokenPrefix:             "mcp_",
		ClientIDPrefix:          "mcp_c_",
		TablePrefix:             "mcp_",
		Migrations:              true,
		SchedulePrune:           true,
		AuthorizationsPerHour:   60,
		RegistrationsPerHour:    30,
		TokensPerMinute:         60,
		ApprovalsPerHour:        10,
		UnauthorizedMessage:     "Connect your account to use this server.",
	}
}

func (c *Config) readFrom(env *config.Env) {
	c.ResourcePath = env.String("MCP_OAUTH_RESOURCE_PATH", c.ResourcePath)
	c.RoutePrefix = env.String("MCP_OAUTH_ROUTE_PREFIX", c.RoutePrefix)
	c.DynamicRegistration = env.Bool("MCP_OAUTH_DCR", c.DynamicRegistration)
	c.ClientMetadataDocuments = env.Bool("MCP_OAUTH_CIMD", c.ClientMetadataDocuments)
	c.AccessTokenTTLSeconds = env.Int("MCP_OAUTH_ACCESS_TTL", c.AccessTokenTTLSeconds)
	c.RefreshTokenDays = env.Int("MCP_OAUTH_REFRESH_DAYS", c.RefreshTokenDays)
	c.RefreshGraceSeconds = env.Int("MCP_OAUTH_REFRESH_GRACE", c.RefreshGraceSeconds)
	c.CodeTTLSeconds = env.Int("MCP_OAUTH_CODE_TTL", c.CodeTTLSeconds)
	c.PendingTTLSeconds = env.Int("MCP_OAUTH_PENDING_TTL", c.PendingTTLSeconds)
	c.MetadataCacheHours = env.Int("MCP_OAUTH_METADATA_CACHE_HOURS", c.MetadataCacheHours)
	c.MetadataMaxStaleHours = env.Int("MCP_OAUTH_METADATA_MAX_STALE_HOURS", c.MetadataMaxStaleHours)
	c.RetentionDays = env.Int("MCP_OAUTH_RETENTION_DAYS", c.RetentionDays)
	c.TokenPrefix = env.String("MCP_OAUTH_TOKEN_PREFIX", c.TokenPrefix)
	c.ClientIDPrefix = env.String("MCP_OAUTH_CLIENT_ID_PREFIX", c.ClientIDPrefix)
	c.TablePrefix = env.String("MCP_OAUTH_TABLE_PREFIX", c.TablePrefix)
	c.Migrations = env.Bool("MCP_OAUTH_MIGRATIONS", c.Migrations)
	c.SchedulePrune = env.Bool("MCP_OAUTH_SCHEDULE_PRUNE", c.SchedulePrune)
	c.AuthorizationsPerHour = env.Int("MCP_OAUTH_AUTHORIZATIONS_PER_HOUR", c.AuthorizationsPerHour)
	c.RegistrationsPerHour = env.Int("MCP_OAUTH_REGISTRATIONS_PER_HOUR", c.RegistrationsPerHour)
	c.TokensPerMinute = env.Int("MCP_OAUTH_TOKENS_PER_MINUTE", c.TokensPerMinute)
	c.ApprovalsPerHour = env.Int("MCP_OAUTH_APPROVALS_PER_HOUR", c.ApprovalsPerHour)
	c.UnauthorizedMessage = env.String("MCP_OAUTH_UNAUTHORIZED_MESSAGE", c.UnauthorizedMessage)
	if raw, ok := env.Lookup("MCP_OAUTH_SCOPES"); ok {
		c.Scopes = nil
		for scope := range strings.SplitSeq(raw, " ") {
			if scope != "" {
				c.Scopes = append(c.Scopes, scope)
			}
		}
	}
}

// Validate checks OAuth settings against the final application configuration.
func (c Config) Validate(app config.App) error {
	u, err := url.Parse(app.URL)
	local := app.Env == config.Local || app.Env == config.Testing
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery ||
		u.RawQuery != "" || strings.Contains(app.URL, "#") ||
		!(u.Scheme == "https" || (local && u.Scheme == "http")) {
		return fmt.Errorf("APP_URL must be an absolute HTTPS URL outside local and testing and have no credentials, query, or fragment")
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return fmt.Errorf("APP_URL port is invalid")
		}
	}
	for _, lifetime := range []struct {
		key   string
		value int
		unit  time.Duration
	}{
		{"MCP_OAUTH_ACCESS_TTL", c.AccessTokenTTLSeconds, time.Second},
		{"MCP_OAUTH_REFRESH_DAYS", c.RefreshTokenDays, 24 * time.Hour},
		{"MCP_OAUTH_REFRESH_GRACE", c.RefreshGraceSeconds, time.Second},
		{"MCP_OAUTH_CODE_TTL", c.CodeTTLSeconds, time.Second},
		{"MCP_OAUTH_PENDING_TTL", c.PendingTTLSeconds, time.Second},
		{"MCP_OAUTH_METADATA_CACHE_HOURS", c.MetadataCacheHours, time.Hour},
		{"MCP_OAUTH_METADATA_MAX_STALE_HOURS", c.MetadataMaxStaleHours, time.Hour},
		{"MCP_OAUTH_RETENTION_DAYS", c.RetentionDays, 24 * time.Hour},
	} {
		if lifetime.value <= 0 || int64(lifetime.value) > (1<<63-1)/int64(lifetime.unit) {
			return fmt.Errorf("%s must be a positive, representable lifetime", lifetime.key)
		}
	}
	if c.AuthorizationsPerHour < 0 || c.RegistrationsPerHour < 0 || c.TokensPerMinute < 0 || c.ApprovalsPerHour < 0 {
		return fmt.Errorf("OAuth rate limits must be nonnegative")
	}
	if !validRoute(c.RoutePrefix) || !validRoute(c.ResourcePath) {
		return fmt.Errorf("OAuth paths must start with / and contain only safe path segments")
	}
	if len(mcpoauth.NewURLs(app.URL, c.ResourcePath, c.RoutePrefix).Resource) > 512 {
		return fmt.Errorf("OAuth resource URL must be at most 512 bytes")
	}
	if !mcpoauth.SafePrefix(c.TokenPrefix, "_-") || !mcpoauth.SafePrefix(c.ClientIDPrefix, "_-") ||
		len(c.TokenPrefix)+46 > mcpoauth.MaxTokenLen || len(c.ClientIDPrefix)+22 > 512 {
		return fmt.Errorf("OAuth credential prefixes must be bounded ASCII letters, digits, underscores, and hyphens")
	}
	if len(c.Scopes) == 0 {
		return fmt.Errorf("MCP_OAUTH_SCOPES must contain at least one valid OAuth scope token")
	}
	for _, scope := range c.Scopes {
		if !mcpoauth.ValidScopeToken(scope) {
			return fmt.Errorf("MCP_OAUTH_SCOPES contains an invalid OAuth scope token")
		}
	}
	if !utf8.ValidString(c.UnauthorizedMessage) {
		return fmt.Errorf("MCP_OAUTH_UNAUTHORIZED_MESSAGE must be valid UTF-8")
	}
	return validateTablePrefix(c.TablePrefix)
}

func validateTablePrefix(prefix string) error {
	if !mcpoauth.SafePrefix(prefix, "_") || prefix[0] >= '0' && prefix[0] <= '9' ||
		len(prefix)+len("authorization_requests") > 63 {
		return fmt.Errorf("MCP_OAUTH_TABLE_PREFIX must make valid SQL identifiers of at most 63 bytes")
	}
	return nil
}

func validRoute(path string) bool {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok {
		return false
	}
	for segment := range strings.SplitSeq(rest, "/") {
		if segment == "." || segment == ".." || !mcpoauth.SafePrefix(segment, "-._~") {
			return false
		}
	}
	return true
}
