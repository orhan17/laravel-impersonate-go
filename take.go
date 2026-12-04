package impersonate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"reflect"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Impersonator is implemented by user models that limit who may impersonate
// other users. A model without it lets every user impersonate.
type Impersonator interface {
	CanImpersonate() bool
}

// Impersonatable is implemented by user models that limit who may be
// impersonated. A model without it lets every user be impersonated.
type Impersonatable interface {
	CanBeImpersonated() bool
}

// TakeImpersonation is dispatched after a user starts impersonating another.
type TakeImpersonation[U any] struct {
	Impersonator *U
	Impersonated *U
}

// LeaveImpersonation is dispatched after an impersonator switches back to
// their own account.
type LeaveImpersonation[U any] struct {
	Impersonator *U
	Impersonated *U
}

// refusal is a reason Take or Leave can't go ahead. A handler that returns it
// with web.Fail answers 403 Forbidden.
type refusal string

func (e refusal) Error() string { return "impersonate: " + string(e) }
func (refusal) StatusCode() int { return http.StatusForbidden }

var (
	// ErrAlreadyImpersonating is returned by Take during an impersonation.
	ErrAlreadyImpersonating error = refusal("already impersonating a user: leave first")
	// ErrNotImpersonating is returned by Leave when there's no impersonation.
	ErrNotImpersonating error = refusal("not impersonating anyone")
	// ErrSelf is returned by Take when the target is the signed-in user.
	ErrSelf error = refusal("a user can't impersonate themselves")
	// ErrCannotImpersonate is returned by Take when the signed-in user's
	// CanImpersonate returns false.
	ErrCannotImpersonate error = refusal("this user may not impersonate others")
	// ErrCannotBeImpersonated is returned by Take when the target's
	// CanBeImpersonated returns false.
	ErrCannotBeImpersonated error = refusal("this user may not be impersonated")
	// ErrImpersonatorGone is returned by Leave when the impersonator was
	// deleted, is hidden by the package's UserFinder, or changed their
	// password since the impersonation started. Leave signs the browser out
	// then, rather than leaving it signed in as the impersonated user.
	ErrImpersonatorGone error = refusal("the impersonator is gone or changed their password: signed out")
)

// state is what the session holds during an impersonation.
type state struct {
	// Impersonator is the original user's ID.
	Impersonator string `json:"impersonator"`
	// Impersonated is the ID of the user they signed in as.
	Impersonated string `json:"impersonated"`
	// Session is the session's ID right after the take, or after the
	// impersonated user's password last changed. auth.Login gives the
	// session a new ID, so a later login ends the impersonation, as the
	// Laravel package's Login listener does.
	Session string `json:"session"`
	// Fingerprint signs the impersonator's password hash, so a password
	// change ends their way back, as it ends their other sessions.
	Fingerprint string `json:"fingerprint"`
	// Password signs the impersonated user's password hash.
	// auth.UpdatePassword gives the session a new ID too, but changes the
	// hash, which tells it from a later login.
	Password string `json:"password"`
}

// current returns the request's impersonation, if there is one and it is
// still the one this session started. It forgets one that a later login
// ended.
func current(r *web.Request) (state, bool) {
	if !r.HasSession() {
		return state{}, false
	}
	svc := serviceOf(r)
	key := svc.Config().SessionKey
	s, ok := r.Session().Value[state](key)
	if !ok {
		return state{}, false
	}
	if id := r.Session().ID(); s.Session != id {
		// The session has a new ID: the impersonated user's password
		// changed, or someone logged in.
		password, changed := svc.passwordChanged(r, s)
		if !changed {
			r.Session().Forget(key)

			return state{}, false
		}
		s.Session, s.Password = id, password
		r.Session().Put(key, s)
	}
	if s.Impersonated != auth.ID(r) {
		return state{}, false
	}

	return s, true
}

// IsImpersonating reports whether the signed-in user is being impersonated.
func IsImpersonating(r *web.Request) bool {
	_, ok := current(r)

	return ok
}

// ImpersonatorID returns the ID of the user who is impersonating the
// signed-in user, or "" when there is no impersonation.
func ImpersonatorID(r *web.Request) string {
	s, _ := current(r)

	return s.Impersonator
}

// FindImpersonator returns the user who is impersonating the signed-in user,
// or nil when there is no impersonation.
func FindImpersonator[U any](r *web.Request) (*U, error) {
	s, ok := current(r)
	if !ok {
		return nil, nil
	}

	return from[U](r).users.Find(r, s.Impersonator)
}

// CanImpersonate reports whether the signed-in user may impersonate others,
// such as to show an "Impersonate" button. It is false for a guest.
func CanImpersonate[U any](r *web.Request) bool {
	return auth.ID(r) != "" && canImpersonate(auth.User[U](r))
}

// CanBeImpersonated reports whether the signed-in user may impersonate user:
// someone is signed in, user isn't nil or them, and user may be
// impersonated. Like the Laravel package's helper, it doesn't ask the
// signed-in user's CanImpersonate; use CanImpersonate for that.
func CanBeImpersonated[U any](r *web.Request, user *U) bool {
	id := auth.ID(r)

	return id != "" && user != nil && id != idOf(user) && canBeImpersonated(user)
}

// Take signs the browser in as target and remembers the signed-in user in
// the session, so Leave can switch back:
//
//	if err := impersonate.Take(r, &customer); err != nil {
//		return web.Fail(err)
//	}
//
// Take refuses with a 403 error a guest, a user already impersonating, the
// user themselves, and users that the Impersonator and Impersonatable
// methods rule out, and a nil target. It then dispatches TakeImpersonation,
// and returns a listener's error after the impersonation started.
func Take[U any](r *web.Request, target *U) error {
	impersonator, err := impersonatorOf[U](r)
	if err != nil {
		return err
	}

	return take(r, impersonator, target)
}

// impersonatorOf returns the signed-in user, when they may start an
// impersonation.
func impersonatorOf[U any](r *web.Request) (*U, error) {
	if auth.ID(r) == "" {
		return nil, auth.ErrUnauthenticated
	}
	if IsImpersonating(r) {
		return nil, ErrAlreadyImpersonating
	}
	impersonator := auth.User[U](r)
	if !canImpersonate(impersonator) {
		return nil, ErrCannotImpersonate
	}

	return impersonator, nil
}

func take[U any](r *web.Request, impersonator, target *U) error {
	if target == nil {
		return ErrCannotBeImpersonated
	}
	if idOf(target) == idOf(impersonator) {
		return ErrSelf
	}
	if !canBeImpersonated(target) {
		return ErrCannotBeImpersonated
	}
	fingerprint, err := fingerprintOf(r, impersonator)
	if err != nil {
		return err
	}
	password, err := fingerprintOf(r, target)
	if err != nil {
		return err
	}

	if err := auth.Login(r, target, false); err != nil {
		return err
	}
	r.Session().Put(settingsOf(r).SessionKey, state{
		Impersonator: idOf(impersonator),
		Impersonated: idOf(target),
		Session:      r.Session().ID(),
		Fingerprint:  fingerprint,
		Password:     password,
	})

	return event.Dispatch(r, TakeImpersonation[U]{Impersonator: impersonator, Impersonated: target})
}

// Leave signs the impersonator back in and forgets the impersonation. It
// returns ErrNotImpersonating when there is none, and ErrImpersonatorGone,
// after signing the browser out, when the impersonator can't come back. It
// then dispatches LeaveImpersonation.
func Leave[U any](r *web.Request) error {
	s, ok := current(r)
	if !ok {
		return ErrNotImpersonating
	}
	impersonator, err := from[U](r).users.Find(r, s.Impersonator)
	if err != nil {
		return err
	}
	if impersonator == nil || !fingerprintMatches(r, impersonator, s.Fingerprint) {
		// Signing out with auth.Logout would also log the impersonated user
		// out of their remember-me devices, so only the session goes.
		r.Session().Invalidate()

		return ErrImpersonatorGone
	}

	impersonated := auth.User[U](r)
	if err := auth.Login(r, impersonator, false); err != nil {
		return err
	}
	r.Session().Forget(settingsOf(r).SessionKey)

	return event.Dispatch(r, LeaveImpersonation[U]{Impersonator: impersonator, Impersonated: impersonated})
}

func canImpersonate(user any) bool {
	can, ok := user.(Impersonator)

	return !ok || can.CanImpersonate()
}

func canBeImpersonated(user any) bool {
	can, ok := user.(Impersonatable)

	return !ok || can.CanBeImpersonated()
}

// idOf returns the user's ID as text, as auth.ID does.
func idOf[U any](user *U) string {
	return fmt.Sprint(reflect.ValueOf(user).Elem().FieldByName("ID").Interface())
}

// passwordOf returns the user's password hash, from the Password field that
// auth.Session requires.
func passwordOf[U any](user *U) string {
	field := reflect.ValueOf(user).Elem().FieldByName("Password")
	if field.Kind() == reflect.Pointer {
		if field.IsNil() {
			return ""
		}
		field = field.Elem()
	}

	return field.String()
}

// fingerprintOf signs the user's password hash with the application key.
func fingerprintOf[U any](ctx context.Context, user *U) (string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return "", err
	}

	return sign(encrypter.Keys()[0], passwordOf(user)), nil
}

// fingerprintMatches reports whether fingerprint signs the user's password
// hash with the application key or a previous one.
func fingerprintMatches[U any](ctx context.Context, user *U, fingerprint string) bool {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return false
	}
	for _, key := range encrypter.Keys() {
		if hmac.Equal([]byte(sign(key, passwordOf(user))), []byte(fingerprint)) {
			return true
		}
	}

	return false
}

func sign(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))

	return hex.EncodeToString(mac.Sum(nil))
}
