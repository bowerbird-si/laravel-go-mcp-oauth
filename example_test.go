package mcpoauth_test

import (
	"encoding/json"
	"fmt"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
)

func Example() {
	urls := mcpoauth.NewURLs("https://server.example", "/mcp", "/oauth")
	challenge, err := mcpoauth.UnauthorizedChallenge(urls.ResourceMetadata, []string{"mcp"}, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(challenge)
	// Output: Bearer resource_metadata="https://server.example/.well-known/oauth-protected-resource/mcp", scope="mcp offline_access"
}

func ExampleVerifyPKCE() {
	fmt.Println(mcpoauth.VerifyPKCE(
		"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
	))
	// Output: true
}

func ExampleParseRegistration() {
	registration, err := mcpoauth.ParseRegistration([]byte(`{"redirect_uris":["http://127.0.0.1/callback"]}`))
	if err != nil {
		panic(err)
	}
	fmt.Println(registration.Response("client_01", 42)["token_endpoint_auth_method"])
	// Output: none
}

func ExampleProtectedResourceMetadata() {
	urls := mcpoauth.NewURLs("https://server.example", "/mcp", "/oauth")
	body, err := json.Marshal(mcpoauth.ProtectedResourceMetadata(urls, []string{"mcp"}))
	if err != nil {
		panic(err)
	}
	fmt.Println(string(body))
	// Output: {"resource":"https://server.example/mcp","authorization_servers":["https://server.example"],"scopes_supported":["mcp","offline_access"],"bearer_methods_supported":["header"]}
}
