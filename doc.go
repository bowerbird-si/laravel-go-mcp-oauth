// Package mcpoauth provides framework-free OAuth 2.1 protocol primitives for MCP servers.
// It validates public client registrations, callback URIs, PKCE S256 proofs, scopes, and
// resource indicators. It builds discovery metadata and bearer challenges and fetches
// client ID metadata documents from public HTTPS endpoints.
//
// Applications should validate registered callbacks before assessing client identity and
// validate presented credential lengths before computing digests or querying storage.
package mcpoauth
