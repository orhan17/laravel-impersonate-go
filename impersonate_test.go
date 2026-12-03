package impersonate_test

import (
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	impersonate "github.com/orhan17/laravel-impersonate-go"
)

func TestTakingSignsInAsTheUserAndLeavingSwitchesBack(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/").AssertAuthenticatedAs(&customer)
	browser.Get("/me").AssertOK().AssertSee(path("Jess, impersonated by Taylor (%d)", admin))

	browser.Post("/impersonate/leave", nil).AssertRedirect("/").AssertAuthenticatedAs(&admin)
	browser.Get("/me").AssertOK().AssertSee("Taylor").AssertDontSee("impersonated")
}

func TestTheFunctionsWorkWithoutTheRoutes(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Get(path("/take/%d", customer)).AssertOK().AssertSee("taken")
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")
	browser.Get("/leave").AssertOK().AssertSee("left")
	browser.Get("/me").AssertSee("Taylor").AssertDontSee("impersonated")
}

func TestEventsAreDispatched(t *testing.T) {
	client := newApp(t)
	events := eventtest.New(client)
	browser := client.NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	events.AssertDispatched(func(e impersonate.TakeImpersonation[User]) bool {
		return e.Impersonator.ID == admin.ID && e.Impersonated.ID == customer.ID
	})
	events.AssertNotDispatched[impersonate.LeaveImpersonation[User]]()

	browser.Post("/impersonate/leave", nil).AssertRedirect("/")
	events.AssertDispatched(func(e impersonate.LeaveImpersonation[User]) bool {
		return e.Impersonator.ID == admin.ID && e.Impersonated.ID == customer.ID
	})
}

func TestAUserCantImpersonateThemselves(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", admin), nil).AssertForbidden()
	browser.Get("/me").AssertSee("Taylor").AssertDontSee("impersonated")
}

func TestCanImpersonateRefusesUsers(t *testing.T) {
	browser := newApp(t).NewBrowser()
	_, customer, _, otherAdmin := people(t, browser)
	browser.Get(path("/login/%d", customer)).AssertOK()

	browser.Post(path("/impersonate/take/%d", otherAdmin), nil).AssertForbidden()
	browser.Get(path("/take/%d", otherAdmin)).AssertForbidden()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
}

func TestAUserWhoMayNotImpersonateCantTellWhichUsersExist(t *testing.T) {
	browser := newApp(t).NewBrowser()
	_, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", customer)).AssertOK()

	browser.Post("/impersonate/take/999", nil).AssertForbidden()
}

func TestCanBeImpersonatedRefusesUsers(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, protected, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", protected), nil).AssertForbidden()
	browser.Get("/me").AssertSee("Taylor").AssertDontSee("impersonated")
}

func TestAnUnknownUserIsNotFound(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post("/impersonate/take/999", nil).AssertNotFound()
}

func TestGuestsCantTake(t *testing.T) {
	browser := newApp(t).NewBrowser()
	_, customer, _, _ := people(t, browser)

	browser.PostJSON(path("/impersonate/take/%d", customer), nil).AssertUnauthorized()
	browser.Get(path("/take/%d", customer)).AssertUnauthorized()
}

func TestAnImpersonatorCantTakeAgain(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, _, otherAdmin := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	// The impersonated admin may impersonate too, but not while
	// impersonated.
	browser.Post(path("/impersonate/take/%d", otherAdmin), nil).AssertRedirect("/")
	browser.Post(path("/impersonate/take/%d", admin), nil).AssertForbidden()
	browser.Get("/me").AssertSee("Nuno, impersonated by Taylor")
}

func TestLeavingWithoutAnImpersonationIsForbidden(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, _, _ := people(t, browser)

	browser.Post("/impersonate/leave", nil).AssertForbidden()
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post("/impersonate/leave", nil).AssertForbidden()
	browser.Get("/leave").AssertForbidden()
	browser.Get("/me").AssertSee("Taylor")
}

func TestADeletedImpersonatorIsSignedOutOnLeaving(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	if err := model.Delete(browser.Context(), &admin); err != nil {
		t.Fatal(err)
	}

	browser.Post("/impersonate/leave", nil).AssertRedirect("/").AssertGuest()
	browser.Get("/me").AssertSee("guest")
}

func TestLeaveReportsAGoneImpersonator(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Get(path("/take/%d", customer)).AssertOK()

	if err := model.Delete(browser.Context(), &admin); err != nil {
		t.Fatal(err)
	}

	browser.Get("/leave").AssertForbidden()
	browser.Get("/me").AssertSee("guest")
}

func TestAPasswordChangeEndsTheWayBack(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	if err := model.Update(browser.Context(), &admin, db.Values{"password": "hash-changed"}); err != nil {
		t.Fatal(err)
	}

	browser.Post("/impersonate/leave", nil).AssertRedirect("/").AssertGuest()
	browser.Get("/me").AssertSee("guest")
}

func TestASuspendedImpersonatorCantComeBack(t *testing.T) {
	browser := newAppWith(t, impersonate.New[User]().WithUsers(activeUsers{})).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	if err := model.Update(browser.Context(), &admin, db.Values{"suspended_at": "now"}); err != nil {
		t.Fatal(err)
	}

	browser.Post("/impersonate/leave", nil).AssertRedirect("/").AssertGuest()
}

func TestTheUserFinderHidesUsersFromTheTakeRoute(t *testing.T) {
	browser := newAppWith(t, impersonate.New[User]().WithUsers(activeUsers{})).NewBrowser()
	admin, _, _, _ := people(t, browser)
	suspended := "now"
	hidden := createUser(t, browser, User{Name: "Hidden", SuspendedAt: &suspended})
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", hidden), nil).AssertNotFound()
}

func TestALaterLoginEndsTheImpersonation(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, otherAdmin := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	browser.Get("/impersonator").AssertSee("Taylor")

	browser.Get(path("/login/%d", otherAdmin)).AssertOK()
	browser.Get("/me").AssertSee("Nuno").AssertDontSee("impersonated")
	browser.Get("/impersonator").AssertSee(`none "" <nil>`)
	browser.Post("/impersonate/leave", nil).AssertForbidden()

	// Signing in as the impersonated user again doesn't bring the way back.
	browser.Get(path("/login/%d", customer)).AssertOK()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
	browser.Post("/impersonate/leave", nil).AssertForbidden()
}

func TestAnotherBrowserIsntImpersonating(t *testing.T) {
	client := newApp(t)
	admin, customer, _, _ := people(t, client)
	browser, phone := client.NewBrowser(), client.NewBrowser()
	browser.Get(path("/login/%d", admin)).AssertOK()
	phone.Get(path("/login/%d", customer)).AssertOK()

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	phone.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
	phone.Post("/impersonate/leave", nil).AssertForbidden()
}

func TestProtectKeepsImpersonatorsOut(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Get("/billing").AssertOK().AssertSee("Taylor")

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	browser.From("/me").Get("/billing").AssertRedirect("/me")
	browser.GetJSON("/billing").AssertForbidden()

	browser.Post("/impersonate/leave", nil).AssertRedirect("/")
	browser.Get("/billing").AssertOK().AssertSee("Taylor")
}

func TestProtectLetsGuestsThrough(t *testing.T) {
	newApp(t).Get("/billing").AssertOK().AssertSee("guest")
}

func TestTheHelpersTellWhoMayImpersonateWhom(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, protected, _ := people(t, browser)

	browser.Get(path("/can/%d", customer)).AssertSee("can impersonate: false, can be impersonated: false")

	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Get(path("/can/%d", customer)).AssertSee("can impersonate: true, can be impersonated: true")
	browser.Get(path("/can/%d", protected)).AssertSee("can be impersonated: false")
	browser.Get(path("/can/%d", admin)).AssertSee("can be impersonated: false")

	browser.Get(path("/login/%d", customer)).AssertOK()
	browser.Get(path("/can/%d", admin)).AssertSee("can impersonate: false, can be impersonated: true")
}

func TestRedirectsFollowTheConfiguration(t *testing.T) {
	browser := newApp(t, func(cfg *impersonate.Config) {
		cfg.TakeRedirectTo = "dashboard"
		cfg.LeaveRedirectTo = "/admin/users"
	}).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirectToRoute("dashboard")
	browser.Post("/impersonate/leave", nil).AssertRedirect("/admin/users")
}

func TestRedirectsCanGoBack(t *testing.T) {
	browser := newApp(t, func(cfg *impersonate.Config) {
		cfg.TakeRedirectTo = "back"
		cfg.LeaveRedirectTo = "back"
	}).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.From("/admin/users").Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/admin/users")
	browser.From("/orders").Post("/impersonate/leave", nil).AssertRedirect("/orders")
}

func TestTheEnvironmentConfiguresThePackage(t *testing.T) {
	pkg := impersonate.New[User]()
	newAppWith(t, pkg, laraveltest.Env(map[string]string{
		"IMPERSONATE_SESSION_KEY":       "acting_for",
		"IMPERSONATE_TAKE_REDIRECT_TO":  "/home",
		"IMPERSONATE_LEAVE_REDIRECT_TO": "back",
	}))

	want := impersonate.Config{SessionKey: "acting_for", TakeRedirectTo: "/home", LeaveRedirectTo: "back"}
	if got := pkg.Config(); got != want {
		t.Errorf("Config() = %+v, want %+v", got, want)
	}
}

func TestTheDefaults(t *testing.T) {
	pkg := impersonate.New[User]()
	newAppWith(t, pkg)

	want := impersonate.Config{SessionKey: "impersonated_by", TakeRedirectTo: "/", LeaveRedirectTo: "/"}
	if got := pkg.Config(); got != want {
		t.Errorf("Config() = %+v, want %+v", got, want)
	}
}

func TestTheSessionKeyIsConfigurable(t *testing.T) {
	browser := newApp(t, func(cfg *impersonate.Config) { cfg.SessionKey = "acting_for" }).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")
	browser.Get("/session/acting_for").AssertSee("true")
	browser.Get("/session/impersonated_by").AssertSee("false")

	browser.Post("/impersonate/leave", nil).AssertRedirect("/")
	browser.Get("/session/acting_for").AssertSee("false")
}

func TestAnEmptySessionKeyFailsTheApplication(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{impersonate.New[User](func(cfg *impersonate.Config) { cfg.SessionKey = "" })},
	})
	if err == nil || !strings.Contains(err.Error(), "session key is empty") {
		t.Errorf("laravel.New() error = %v, want the empty session key", err)
	}
}

func TestAUserFromAnotherGuardIsntTheImpersonatedOne(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, otherAdmin := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	// The session still holds the impersonation, but the request's user
	// came from elsewhere.
	browser.ActingAs(&otherAdmin).Get("/me").AssertSee("Nuno").AssertDontSee("impersonated")
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")
}
