# Impersonate users in Laravel Go

A port of [lab404/laravel-impersonate](https://github.com/404labfr/laravel-impersonate) to [Laravel Go](https://laravel.com/go): sign in as one of your users, then switch back to your own account.

- `impersonate.Take` and `impersonate.Leave` remember the original user in the session and switch with `auth.Login`
- `IsImpersonating`, `ImpersonatorID` and `FindImpersonator` tell who is behind the current user
- `CanImpersonate` and `CanBeImpersonated` methods on your user model decide who may impersonate whom
- `impersonate.Protect` keeps impersonators out of pages such as billing
- Ready-made take and leave routes with configurable redirects
- `TakeImpersonation` and `LeaveImpersonation` events
- A password change or a deleted impersonator ends the way back, and any later login ends the impersonation

> **Status:** early release (`v0.x`). The API may change before `v1.0.0`; breaking changes will be listed in the release notes.

## Installation

```shell
go get github.com/orhan17/laravel-impersonate-go
```

The package needs Laravel Go v0.3.0 or later. Your user model implements `auth.Authenticatable` (`AuthIdentifier`, `AuthPassword` and `AuthRememberToken`), as Laravel Go v0.3.0 asks of every user model; see its [upgrade guide](https://github.com/laravel/go-framework/blob/0.x/docs/upgrade.md).

List the package in `bootstrap/app.go` with your user model, the one `auth.Session` logs in:

```go
import impersonate "github.com/orhan17/laravel-impersonate-go"

Packages: []laravel.Package{impersonate.New[models.User]()},
```

If you register your own `auth.Users` in `laravel.Options.Users`, pass it to the package too, so users it hides (like suspended accounts) can't be impersonated and can't switch back:

```go
impersonate.New[models.User]().WithUsers(models.Users{})
```

Without it, the package finds users with `model.Find`. The package can't see what you registered in `laravel.Options.Users`, so it can't warn you when they differ. If they do, an administrator can take a user your `auth.Users` hides, and on the next request `auth.Session` doesn't find that user and signs the whole browser out.

## Usage

### The ready-made routes

Register the routes in the web routes that run `auth.Session`:

```go
route.Middleware(auth.Session[models.User]{}).Group(func(route *routing.Router) {
	impersonate.Routes[models.User](route)
})
```

- `POST /impersonate/take/{id}`, named `impersonate`, signs in as the user with that ID and redirects to `TakeRedirectTo`.
- `POST /impersonate/leave`, named `impersonate.leave`, switches back and redirects to `LeaveRedirectTo`.

Both are forms, so they carry the CSRF token:

```html
<form method="POST" action="{{route "impersonate" "id" .User.ID}}">
	{{csrfField}}
	<button>Impersonate {{.User.Name}}</button>
</form>
```

A guest who takes is unauthenticated. A refusal, such as a user who may not impersonate, answers `403 Forbidden`, and an unknown user `404 Not Found`.

### In your own handlers

```go
func Impersonate(r *web.Request) *web.Response {
	user, err := model.Find[models.User](r, r.PathValue("user"))
	if err != nil {
		return web.Fail(err)
	}
	if err := impersonate.Take(r, &user); err != nil {
		return web.Fail(err)
	}

	return web.Redirect("/")
}

func StopImpersonating(r *web.Request) *web.Response {
	if err := impersonate.Leave[models.User](r); err != nil {
		return web.Fail(err)
	}

	return web.Redirect("/admin/users")
}
```

`Take` refuses with a `403` error a user who is already impersonating, the user themselves, a `nil` target, and the users your model's methods rule out. `Leave` returns `impersonate.ErrNotImpersonating` when there is nothing to leave.

To know who is behind the current user, such as to show a "Leave impersonation" banner:

```go
impersonate.IsImpersonating(r)                  // true during an impersonation
impersonate.ImpersonatorID(r)                   // the original user's ID, or ""
impersonate.FindImpersonator[models.User](r)    // the original user, or nil
```

### Who may impersonate whom

By default every user may impersonate and be impersonated. Add either method to your model to limit it:

```go
func (u User) CanImpersonate() bool {
	return u.IsAdmin
}

func (u User) CanBeImpersonated() bool {
	return !u.IsAdmin
}
```

In a view, pass `impersonate.CanImpersonate[models.User](r)` to show the "Impersonate" buttons at all, and `impersonate.CanBeImpersonated(r, &user)` for each user's button. The second is false for the signed-in user themselves.

### Protecting pages

`impersonate.Protect` keeps impersonators out of a route. It redirects browsers back to the previous page and answers `403 Forbidden` to requests that expect JSON:

```go
route.Middleware(impersonate.Protect{}).Get("/billing", billing.Show)
```

### Events

`impersonate.TakeImpersonation[U]` is dispatched after an impersonation starts, and `impersonate.LeaveImpersonation[U]` after it ends. Both carry `Impersonator` and `Impersonated`:

```go
laravel.Listen(func(ctx context.Context, e impersonate.TakeImpersonation[models.User]) error {
	slog.InfoContext(ctx, "Impersonation started.", "impersonator", e.Impersonator.ID, "impersonated", e.Impersonated.ID)
	return nil
}),
```

### When the way back closes

The session keeps the impersonator's ID and a signature of their password hash, made with your application key. `Leave` signs the browser out, and returns `impersonate.ErrImpersonatorGone`, when the impersonator was deleted, is hidden by your `auth.Users`, or changed their password meanwhile, rather than leaving the browser signed in as the impersonated user. The leave route then redirects as usual.

Any later `auth.Login` in the same browser ends the impersonation too, as the Laravel package does on its `Login` event, and `auth.Logout` forgets it with the rest of the session. Laravel Go has no login event, so the package tells a login by the new session ID that `auth.Login` gives. `auth.UpdatePassword` gives a new session ID too, but it changes the impersonated user's password hash, which the session also keeps a signature of, so changing the user's password during an impersonation keeps it going. A session ID that your own code renews with `r.Session().Regenerate()` looks like a login, and ends the impersonation.

### Two-factor authentication

With [laravel-google2fa-go](https://github.com/orhan17/laravel-google2fa-go), the middleware would ask an administrator who impersonates a user for that user's code, which they can't know, and if the leave route sat behind it, they couldn't leave either. Skip the check during an impersonation:

```go
google2fa.New(func(cfg *google2fa.Config) { cfg.Skip = impersonate.IsImpersonating })
```

Keep the take route behind the two-factor middleware, so only an administrator who passed their own check can start an impersonation.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `IMPERSONATE_SESSION_KEY` | `impersonated_by` | The session key that holds the impersonation |
| `IMPERSONATE_TAKE_REDIRECT_TO` | `/` | Where the take route redirects: a path, a route name, or `back` |
| `IMPERSONATE_LEAVE_REDIRECT_TO` | `/` | Where the leave route redirects: a path, a route name, or `back` |

`impersonate.New` takes functions that change the `impersonate.Config` read from these variables:

```go
impersonate.New[models.User](func(cfg *impersonate.Config) {
	cfg.LeaveRedirectTo = "admin.users.index"
})
```

## Testing

`client.ActingAs` doesn't write to the session, so sign in through a route that calls `auth.Login`, and keep the cookies with `NewBrowser`:

```go
browser := client.NewBrowser()
browser.Post("/login", adminCredentials)

browser.Post(fmt.Sprintf("/impersonate/take/%d", customer.ID), nil).AssertRedirect("/").AssertAuthenticatedAs(&customer)
browser.Post("/impersonate/leave", nil).AssertAuthenticatedAs(&admin)
```

Check the events with `eventtest.New(client).AssertDispatched[impersonate.TakeImpersonation[models.User]]()`.

The package's own tests run with `go test -race ./...`.

## Differences from the Laravel package

- **One user type:** Laravel Go's authentication is typed by the user model, so there are no guards to name. The take route has no `{guardName}` parameter, and the `session_guard`, `session_guard_using` and `default_impersonator_guard` settings and `getImpersonatorGuardName` are left out.
- **POST routes:** the take and leave routes are `POST`, so another site can't start or end an impersonation with a link. Use forms with `csrfField`.
- **Refusals:** a target who can't be impersonated answers `403`, where the Laravel package's controller silently redirects back. Users who may not impersonate get `403` before the target is looked up.
- **Leaving when the impersonator is gone:** the browser is signed out, where the Laravel package keeps it signed in as the impersonated user.
- **Password changes:** a changed impersonator password closes the way back, which the Laravel package doesn't check.
- **Remember cookie:** taking and leaving don't touch the remember-me cookie, so the package has no `saveAuthCookieInSession` dance. If the session expires during an impersonation, the cookie brings back the impersonator, not the impersonated user.
- **Blade directives:** Laravel Go views are Go templates, and packages can't add template functions, so pass `IsImpersonating`, `CanImpersonate` and `CanBeImpersonated` to your views instead of `@impersonating`, `@canImpersonate` and `@canBeImpersonated`.
- **Not ported:** the `laravel-impersonate:leave_redirect_to` session override, the custom `SessionGuard` with `quietLogin` and `quietLogout` (`auth.Login` switches users without events here), and `findUserById` (use your `auth.Users` or `model.Find`).

## Contributing

Contributions are welcome, from bug reports to the features of the Laravel package that aren't ported yet. If you use the package and miss something, open an issue or send a pull request. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the checks.

## License

MIT. See [LICENSE.md](LICENSE.md).
