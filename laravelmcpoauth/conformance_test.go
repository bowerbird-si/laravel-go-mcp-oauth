package laravelmcpoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type testUser struct{ id string }

func (u testUser) AuthIdentifier() string  { return u.id }
func (testUser) AuthPassword() string      { return "synthetic-hash" }
func (testUser) AuthRememberToken() string { return "" }

type testUsers struct{}

func (testUsers) Find(_ context.Context, id string) (*testUser, error)         { return &testUser{id}, nil }
func (testUsers) FindForLogin(context.Context, string) (*testUser, error)      { return nil, nil }
func (testUsers) FindByEmail(context.Context, string) (*testUser, error)       { return nil, nil }
func (testUsers) UpdatePassword(context.Context, *testUser, string) error      { return nil }
func (testUsers) UpdateRememberToken(context.Context, *testUser, string) error { return nil }

type harness struct {
	ctx    context.Context
	app    *laravel.App
	origin string
	client *http.Client
}

func appOptions(t *testing.T, origin, database string, options ...Option) laravel.Options {
	t.Helper()
	if database == "" {
		database = "sqlite:" + filepath.Join(t.TempDir(), "oauth.sqlite")
	}
	env := config.NewEnv(map[string]string{
		"APP_ENV": "testing", "APP_URL": origin, "APP_NAME": "Example Server",
		"APP_KEY": crypt.GenerateKey(crypt.AES256CBC), "APP_BASE_PATH": t.TempDir(),
		"DATABASE_URL": database, "CACHE_STORE": "memory", "SESSION_DRIVER": "memory",
	})
	options = append([]Option{WithUsers[testUser](testUsers{})}, options...)
	return laravel.Options{
		Env: env, Packages: []laravel.Package{New[testUser](options...)},
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Users:   []laravel.UserProvider{laravel.Users[testUser](testUsers{})},
		Logger:  slog.New(slog.NewTextHandler(t.Output(), nil)),
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Middleware(Authenticate[testUser](AllowGuestMethods("server/discover"), RequireScopes("mcp"),
					AllowedOrigins("https://client.example"))).Any("/mcp", func(r *web.Request) *web.Response {
					if user := UserFrom[testUser](r); user != nil {
						if checked := auth.User[testUser](r); checked == nil || checked.id != user.id {
							return web.Abort(500)
						}
						g := MustGrant(r)
						return web.JSON(map[string]any{"id": g.ID, "user": user.id, "client": g.ClientID,
							"pat": g.IsPersonalAccessToken(), "scopes": g.Scopes, "debug": fmt.Sprintf("%#v", g)})
					}
					raw, _ := io.ReadAll(r.Body)
					return web.Text(string(raw))
				})
				r.Middleware(auth.Via(Tokens[testUser]())).Get("/via", func(r *web.Request) *web.Response {
					return web.Text(auth.User[testUser](r).id)
				})
			},
			Web: func(r *routing.Router, _ *config.Config) {
				signIn := func(r *web.Request) *web.Response {
					if err := auth.Login(r, &testUser{"account-1"}, false); err != nil {
						return web.Fail(err)
					}
					return web.NoContent()
				}
				r.Middleware(auth.Session[testUser]{}).Get("/test/sign-in", signIn)
				r.Middleware(auth.Session[testUser]{}).Get("/login", func(r *web.Request) *web.Response {
					if res := signIn(r); res.Status != 204 {
						return res
					}
					return auth.RedirectIntended("/")
				}).Name("login")
			},
		},
	}
}

func openHarness(t *testing.T, database string, change func(*laravel.Options), options ...Option) harness {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "http://" + server.Listener.Addr().String()
	opts := appOptions(t, origin, database, options...)
	if change != nil {
		change(&opts)
	}
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	ctx := app.Context(t.Context())
	migrations, err := laravel.Migrations(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations {
		if err := migration.Run(ctx); err != nil {
			t.Fatalf("migration %s: %v", migration.Name, err)
		}
	}
	server.Config.Handler = app
	server.Start()
	client := server.Client()
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return harness{ctx, app, origin, client}
}

type response struct {
	status  int
	headers http.Header
	body    string
}

func (h harness) request(t *testing.T, method, path, body string, headers http.Header) response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, h.origin+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{res.StatusCode, res.Header, string(data)}
}

func (r response) expect(t *testing.T, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("HTTP status = %d, want %d", r.status, status)
	}
}

func (r response) json(t *testing.T) map[string]any {
	t.Helper()
	var result map[string]any
	if err := json.Unmarshal([]byte(r.body), &result); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	return result
}

func (r response) location(t *testing.T) *url.URL {
	t.Helper()
	location, err := url.Parse(r.headers.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return location
}

type vectorAssertion struct {
	Equals   json.RawMessage
	Contains *string
	Type     string
	Absent   bool
}

type vectorStep struct {
	Name    string
	Request struct {
		Method, Path   string
		Headers, Query map[string]string
		Body           struct {
			JSON json.RawMessage
			Form map[string]string
		}
	}
	Expect struct {
		Status        int
		Headers, JSON map[string]vectorAssertion
		LocationQuery map[string]vectorAssertion `json:"location_query"`
	}
	Capture map[string]json.RawMessage
}

func TestConformance(t *testing.T) {
	files, err := filepath.Glob("../testdata/conformance/*.json")
	if err != nil || len(files) != 3 {
		t.Fatalf("expected all three conformance vector files: %v %v", files, err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var suite struct{ Steps []vectorStep }
			if err := json.Unmarshal(data, &suite); err != nil || len(suite.Steps) == 0 {
				t.Fatalf("empty or invalid suite: %v", err)
			}
			h := openHarness(t, "", nil)
			vars := map[string]string{"origin": h.origin}
			for _, step := range suite.Steps {
				t.Log(step.Name)
				runVector(t, h, step, vars)
			}
		})
	}
}

func interpolate(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, "${"+k+"}", v)
	}
	return s
}

func runVector(t *testing.T, h harness, step vectorStep, vars map[string]string) {
	t.Helper()
	req := step.Request
	path := interpolate(req.Path, vars)
	query := url.Values{}
	for name, value := range req.Query {
		query.Set(name, interpolate(value, vars))
	}
	if len(query) != 0 {
		path += "?" + query.Encode()
	}
	headers := http.Header{}
	for name, value := range req.Headers {
		headers.Set(name, interpolate(value, vars))
	}
	var body string
	switch {
	case req.Body.JSON != nil:
		headers.Set("Content-Type", "application/json")
		body = interpolate(string(req.Body.JSON), vars)
	case req.Body.Form != nil:
		headers.Set("Content-Type", formType)
		form := url.Values{}
		for name, value := range req.Body.Form {
			form.Set(name, interpolate(value, vars))
		}
		body = form.Encode()
	}
	res := h.request(t, req.Method, path, body, headers)
	res.expect(t, step.Expect.Status)
	location := res.location(t)
	var document any
	if bytes.HasPrefix(bytes.TrimSpace([]byte(res.body)), []byte("{")) {
		if err := json.Unmarshal([]byte(res.body), &document); err != nil {
			t.Fatal(err)
		}
	}
	for key, rule := range step.Expect.Headers {
		testVectorAssertion(t, key, res.headers.Get(key), len(res.headers.Values(key)) != 0, rule, vars)
	}
	for key, rule := range step.Expect.JSON {
		value, ok := jsonPointer(document, key)
		testVectorAssertion(t, key, value, ok, rule, vars)
	}
	for key, rule := range step.Expect.LocationQuery {
		testVectorAssertion(t, key, location.Query().Get(key), location.Query().Has(key), rule, vars)
	}
	for key, rule := range step.Capture {
		if string(rule) == `"location_path"` {
			vars[key] = location.Path
			continue
		}
		var source struct {
			JSON  string
			Query string   `json:"location_query"`
			Body  []string `json:"body_between"`
		}
		if err := json.Unmarshal(rule, &source); err != nil {
			t.Fatal(err)
		}
		switch {
		case source.JSON != "":
			v, ok := jsonPointer(document, source.JSON)
			if !ok {
				t.Fatalf("could not capture %s", key)
			}
			vars[key], _ = v.(string)
		case source.Query != "":
			vars[key] = location.Query().Get(source.Query)
		case len(source.Body) == 2:
			_, tail, found := strings.Cut(res.body, source.Body[0])
			value, _, closed := strings.Cut(tail, source.Body[1])
			if !found || !closed {
				t.Fatalf("could not capture %s from body", key)
			}
			vars[key] = value
		default:
			t.Fatalf("unknown capture %s", key)
		}
		if vars[key] == "" {
			t.Fatalf("captured empty value for %s", key)
		}
	}
}

func jsonPointer(node any, path string) (any, bool) {
	for key := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		key = strings.NewReplacer("~1", "/", "~0", "~").Replace(key)
		switch value := node.(type) {
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(value) {
				return nil, false
			}
			node = value[i]
		case map[string]any:
			inner, ok := value[key]
			if !ok {
				return nil, false
			}
			node = inner
		default:
			return nil, false
		}
	}
	return node, true
}

func testVectorAssertion(t *testing.T, key string, value any, found bool, rule vectorAssertion, vars map[string]string) {
	t.Helper()
	if rule.Absent {
		if found {
			t.Fatalf("%s unexpectedly present", key)
		}
		return
	}
	if !found {
		t.Fatalf("%s missing", key)
	}
	switch {
	case rule.Equals != nil:
		var expected any
		if err := json.Unmarshal([]byte(interpolate(string(rule.Equals), vars)), &expected); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(expected, value) {
			t.Fatalf("%s did not equal the conformance vector", key)
		}
	case rule.Contains != nil:
		if s, ok := value.(string); !ok || !strings.Contains(s, interpolate(*rule.Contains, vars)) {
			t.Fatalf("%s lacked required value", key)
		}
	case rule.Type == "string":
		if s, ok := value.(string); !ok || s == "" {
			t.Fatalf("%s was not a nonempty string", key)
		}
	case rule.Type == "number":
		if _, ok := value.(float64); !ok {
			t.Fatalf("%s was not a number", key)
		}
	default:
		t.Fatalf("unknown assertion for %s", key)
	}
}
