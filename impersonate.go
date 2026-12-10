// Package impersonate is a port of lab404/laravel-impersonate to Laravel Go:
// it lets a signed-in user, such as an administrator, sign in as another user
// and later switch back, remembering the original user in the session.
package impersonate

import (
	"context"
	"errors"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// Config is the package's settings.
type Config struct {
	// SessionKey is the session key that holds the impersonation, with the
	// impersonator's ID. IMPERSONATE_SESSION_KEY sets it, and it is
	// "impersonated_by" unless set.
	SessionKey string
	// TakeRedirectTo is where the take route sends the browser after an
	// impersonation starts: a path, a route name, or "back" for the
	// previous page. IMPERSONATE_TAKE_REDIRECT_TO sets it, and it is "/"
	// unless set.
	TakeRedirectTo string
	// LeaveRedirectTo is where the leave route sends the browser after an
	// impersonation ends, in the same forms as TakeRedirectTo.
	// IMPERSONATE_LEAVE_REDIRECT_TO sets it, and it is "/" unless set.
	LeaveRedirectTo string
}

// UserFinder finds a user by ID. auth.ModelUsers and the application's own
// auth.Users implement it.
type UserFinder[U auth.Authenticatable] interface {
	Find(ctx context.Context, id string) (*U, error)
}

// Impersonate is the package. Install it with laravel.Options.Packages. The
// type parameter is the application's user model, the one auth.Session logs
// in.
type Impersonate[U auth.Authenticatable] struct {
	configure []func(cfg *Config)
	cfg       Config
	users     UserFinder[U]
}

// New returns the package. Each configure function changes the settings that
// the package read from the environment.
func New[U auth.Authenticatable](configure ...func(cfg *Config)) *Impersonate[U] {
	return &Impersonate[U]{configure: configure, users: auth.ModelUsers[U]{}}
}

// WithUsers makes the package find users with users, such as the auth.Users
// type that the application registers in laravel.Options.Users, so a user it
// hides (like a suspended account) can't be impersonated and a hidden
// impersonator can't switch back. Without it, the package finds users with
// model.Find.
func (i *Impersonate[U]) WithUsers(users UserFinder[U]) *Impersonate[U] {
	i.users = users

	return i
}

// Register installs the package in an application.
func (i *Impersonate[U]) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		SessionKey:      env.String("IMPERSONATE_SESSION_KEY", "impersonated_by"),
		TakeRedirectTo:  env.String("IMPERSONATE_TAKE_REDIRECT_TO", "/"),
		LeaveRedirectTo: env.String("IMPERSONATE_LEAVE_REDIRECT_TO", "/"),
	}
	for _, change := range i.configure {
		change(&cfg)
	}
	if cfg.SessionKey == "" {
		return errors.New("impersonate: the session key is empty: set IMPERSONATE_SESSION_KEY or leave it unset for \"impersonated_by\"")
	}
	i.cfg = cfg

	app.Services(i)

	return nil
}

// Config returns the settings the package started with.
func (i *Impersonate[U]) Config() Config {
	return i.cfg
}

func from[U auth.Authenticatable](ctx context.Context) *Impersonate[U] {
	return laravel.ServicesOf[*Impersonate[U]](ctx)
}

// service is the package for code that doesn't name the user type, such as
// the Protect middleware.
type service interface {
	Config() Config
	passwordChanged(r *web.Request, s state) (string, bool)
}

func serviceOf(ctx context.Context) service {
	return laravel.ServicesOf[service](ctx)
}

// settingsOf returns the package's settings for code that doesn't name the
// user type.
func settingsOf(ctx context.Context) Config {
	return serviceOf(ctx).Config()
}

// passwordChanged reports whether the signed-in user is the one s
// impersonates and their password hash changed since s signed it, and
// returns the new hash's signature. A state without a signature, from an
// older version, never changed.
func (i *Impersonate[U]) passwordChanged(r *web.Request, s state) (string, bool) {
	if s.Password == "" || s.Impersonated != auth.ID(r) {
		return "", false
	}
	user := auth.User[U](r)
	if user == nil || fingerprintMatches(r, user, s.Password) {
		return "", false
	}
	password, err := fingerprintOf(r, user)

	return password, err == nil
}

var _ laravel.Package = (*Impersonate[checkUser])(nil)

// checkUser is a user type for the check above.
type checkUser struct{}

func (checkUser) AuthIdentifier() string    { return "" }
func (checkUser) AuthPassword() string      { return "" }
func (checkUser) AuthRememberToken() string { return "" }
