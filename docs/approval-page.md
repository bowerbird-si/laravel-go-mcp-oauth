# The approval page

Customize the browser approval screen where users decide whether an AI assistant may access your Laravel for Go application with their account.

## What it shows

The page presents evidence for the selected callback and labels self-asserted claims separately.

| The app is | Because | The page says |
| --- | --- | --- |
| **Verified** | The selected HTTPS callback comes from a known client's CIMD document or matches a known client's callback | "Connect Claude to Your App?", and where its details come from |
| **Local program** | A known registration uses a loopback or private-use callback | "Connect a program on this computer to Your App?" and "It says it is Codex. Only continue if you just started it yourself." |
| **Unreviewed** | Nothing proves who it is | "Connect an app to Your App?", the name it calls itself, its host, and a caution to continue only if you started the connection yourself |
| **Lookalike** | It is unreviewed and its name imitates a known client or protected name (including look-alike letters) | "This app isn't Claude" and tells the person to cancel |

The lookalike check runs NFKC normalization and folds common Latin, Cyrillic and Greek look-alikes, matching adjacent whole words when joining them without separators equals a folded protected name. The service name comes from `APP_NAME`.

## Guests

A visitor who is not signed in sees **Log in** and, if configured, **Create an account**:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithRegisterURL("/register"),
)
```

**Log in** points to `GET /oauth/authorize/{pending}/continue`, which runs behind `auth.Authenticate{}`. That middleware saves the intended URL in the session and redirects to your named `"login"` route; ending login with `auth.RedirectIntended(...)` returns the person to the approval page.

## Who may approve

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithCanApprove(func(_ context.Context, user *User) (bool, error) {
		return user.EmailVerifiedAt != nil, nil
	}),
)
```

An account rejected by `WithCanApprove` sees the approval page without the **Connect** button.

## Names and wording

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithUserDisplay(func(user *User) laravelmcpoauth.UserDisplay {
		return laravelmcpoauth.UserDisplay{Name: user.Name, Email: user.Email}
	}),
	laravelmcpoauth.WithScopeLabel("mcp", "Read your projects and tasks"),
	laravelmcpoauth.WithProtectName("Your Company"),
)
```

- `WithUserDisplay`: `auth.Authenticatable` exposes only an identifier, so supply the name and email to display. Without it the page displays `"Your account"`.
- `WithScopeLabel`: custom wording for each scope token on the approval screen.
- `WithProtectName`: additional brand names unreviewed apps may not imitate. `"Anthropic"`, `"OpenAI"` and all known client names are protected automatically.

## Overriding the views

The package embeds two `html/template` views registered under the `mcp-oauth` namespace: `mcp-oauth::approve` and `mcp-oauth::problem`. Override them by placing your own templates in `resources/views/vendor/mcp-oauth/approve.html` and `resources/views/vendor/mcp-oauth/problem.html`.

`mcp-oauth::approve` receives a `laravelmcpoauth.ApprovalView`:

| Field | What |
| --- | --- |
| `ServiceName` | Your `APP_NAME` |
| `App.Name` | The verified name, or the display host |
| `App.Verdict` | `"Verified"`, `"LocalProgram"`, `"Unreviewed"` or `"Lookalike"` |
| `App.Host` | Where the app's details come from |
| `App.Local` | Whether the callback targets a local or native program |
| `App.ClaimedName` | Known name claimed by a `LocalProgram`, or self-asserted name for `Unreviewed`/`Lookalike` |
| `App.Imitates` | For `Lookalike`, the known or protected name it imitates |
| `User` | `*UserDisplay` (`Name`, `Email`), or `nil` for a guest |
| `Available` | Whether the signed-in account may approve |
| `Scopes` | `[]ScopeLine` (`Scope`, `Label`) |
| `SignInURL`, `RegisterURL` | Links for guests |
| `DecideURL`, `CSRFToken` | Form target (`POST` with `_token` and `decision` set to `approve`, `deny` or `switch`) |

`mcp-oauth::problem` receives a `map[string]string` with `"error"` and `"error_description"` keys. It renders when a request cannot be trusted enough to redirect back to the client.

The approval page sends `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: private, no-store` and `Referrer-Policy: same-origin`. Keep the hidden `_token` input so Laravel's CSRF middleware accepts the form submission.

## The decision

- **Connect (`approve`)** atomically consumes the pending request, rechecks that the selected callback is still registered, creates or reuses an active grant for the exact scope set, and redirects with `code`, `iss` and `state` plus `Referrer-Policy: no-referrer`.
- **Cancel (`deny`)** consumes the pending request and redirects with `error=access_denied`, `iss` and `state`.
- **Use another account (`switch`)** calls `auth.Logout(r)` and redirects back to the approval page.

Decisions are limited to `MCP_OAUTH_APPROVALS_PER_HOUR` per account (10 by default).
