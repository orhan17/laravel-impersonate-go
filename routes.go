package impersonate

import (
	"errors"
	"go.laravel.com/auth"
	"net/http"

	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Protect is a middleware that keeps impersonators out of a route, such as
// a page with the user's payment details. During an impersonation, it
// redirects browsers back to the previous page and answers 403 Forbidden to
// requests that expect JSON:
//
//	route.Middleware(impersonate.Protect{}).Get("/billing", billing.Show)
type Protect struct{}

// Handle passes the request on unless the signed-in user is impersonated.
func (Protect) Handle(r *web.Request, next web.Next) *web.Response {
	if !IsImpersonating(r) {
		return next(r)
	}
	if r.ExpectsJSON() {
		return web.Fail(errProtected)
	}

	return web.Back()
}

var errProtected error = refusal("impersonators can't open this page")

// Routes registers the ready-made routes on a web router whose middleware
// includes auth.Session[U]:
//
//   - POST /impersonate/take/{id}, named "impersonate", impersonates the user
//     with that ID and redirects to Config.TakeRedirectTo.
//   - POST /impersonate/leave, named "impersonate.leave", switches back and
//     redirects to Config.LeaveRedirectTo.
//
// Guests who take are unauthenticated, as with auth.Authenticate. Refusals,
// such as a user who may not impersonate, answer 403 Forbidden, and an
// unknown user 404 Not Found.
func Routes[U auth.Authenticatable](route *routing.Router) {
	route.Post("/impersonate/take/{id}", takeRoute[U]).Name("impersonate")
	route.Post("/impersonate/leave", leaveRoute[U]).Name("impersonate.leave")
}

func takeRoute[U auth.Authenticatable](r *web.Request) *web.Response {
	// The impersonator is checked first, so a user who may not impersonate
	// can't tell which IDs exist.
	impersonator, err := impersonatorOf[U](r)
	if err != nil {
		return web.Fail(err)
	}
	pkg := from[U](r)
	target, err := pkg.users.Find(r, r.PathValue("id"))
	if err != nil {
		return web.Fail(err)
	}
	if target == nil {
		return web.Abort(http.StatusNotFound)
	}
	if err := take(r, impersonator, target); err != nil {
		return web.Fail(err)
	}

	return redirect(r, pkg.cfg.TakeRedirectTo)
}

func leaveRoute[U auth.Authenticatable](r *web.Request) *web.Response {
	// A gone impersonator is signed out, and goes where everyone leaving
	// does.
	if err := Leave[U](r); err != nil && !errors.Is(err, ErrImpersonatorGone) {
		return web.Fail(err)
	}

	return redirect(r, from[U](r).cfg.LeaveRedirectTo)
}

// redirect goes to a route name, "back" for the previous page, or a path.
func redirect(r *web.Request, to string) *web.Response {
	switch {
	case to == "back":
		return web.Back()
	case urls.Has(r, to):
		return web.RedirectRoute(to)
	}

	return web.Redirect(to)
}
