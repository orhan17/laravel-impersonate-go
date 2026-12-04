package impersonate_test

import "testing"

func TestAPasswordChangeDuringAnImpersonationKeepsIt(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	// auth.UpdatePassword gives the session a new ID, as a login does.
	browser.Get("/password").AssertOK().AssertSee("changed")
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")
	browser.From("/me").Get("/billing").AssertRedirect("/me")

	browser.Get("/password").AssertOK()
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")

	browser.Post("/impersonate/leave", nil).AssertRedirect("/")
	browser.Get("/me").AssertSee("Taylor").AssertDontSee("impersonated")
}

func TestALoginAfterAPasswordChangeStillEndsTheImpersonation(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	browser.Get("/password").AssertOK()
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")

	browser.Get(path("/login/%d", customer)).AssertOK()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
}

func TestAnImpersonationFromTheLastVersionEndsAtTheNextNewSessionID(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")
	browser.Get("/legacy").AssertOK()
	browser.Get("/me").AssertSee("Jess, impersonated by Taylor")

	browser.Get(path("/login/%d", customer)).AssertOK()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
}

func TestALaterLoginAsTheImpersonatedUserEndsIt(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	browser.Get(path("/login/%d", customer)).AssertOK()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
	browser.Get("/billing").AssertOK().AssertSee("Jess")
	browser.Post("/impersonate/leave", nil).AssertForbidden()
	// The stale impersonation is gone, so it can't come back.
	browser.Get("/session/impersonated_by").AssertSee("false")
}

func TestASessionRegeneratedByTheApplicationEndsTheImpersonation(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, customer, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()
	browser.Post(path("/impersonate/take/%d", customer), nil).AssertRedirect("/")

	// Without a password change, a new session ID looks like a new login.
	browser.Get("/regenerate").AssertOK()
	browser.Get("/me").AssertSee("Jess").AssertDontSee("impersonated")
	browser.Get("/session/impersonated_by").AssertSee("false")
}

func TestANilTargetIsRefused(t *testing.T) {
	browser := newApp(t).NewBrowser()
	admin, _, _, _ := people(t, browser)
	browser.Get(path("/login/%d", admin)).AssertOK()

	browser.Get("/take-nil").AssertForbidden()
	browser.Get("/can-nil").AssertOK().AssertSee("false")
	browser.Get("/me").AssertSee("Taylor").AssertDontSee("impersonated")
}
