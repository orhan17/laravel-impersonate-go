package impersonate_test

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	impersonate "github.com/orhan17/laravel-impersonate-go"
)

// User is the application's user. Admins may impersonate, and protected
// users may not be impersonated.
type User struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Password    string    `json:"password"`
	Admin       bool      `json:"admin"`
	Protected   bool      `json:"protected"`
	SuspendedAt *string   `json:"suspended_at"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AuthIdentifier, AuthPassword and AuthRememberToken implement auth.Authenticatable.
func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }

func (u User) CanImpersonate() bool    { return u.Admin }
func (u User) CanBeImpersonated() bool { return !u.Protected }

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("password").Default("")
		table.Boolean("admin").Default(false)
		table.Boolean("protected").Default(false)
		table.String("suspended_at").Nullable()
		table.Timestamps()
	})
}

// activeUsers hides suspended users, as an application's auth.Users might.
type activeUsers struct{}

func (activeUsers) Find(ctx context.Context, id string) (*User, error) {
	user, err := model.Query[User]().WhereNull("suspended_at").Find(ctx, id)

	return auth.Found(&user, err)
}

// login signs the user with the ID in the path in with the session.
func login(r *web.Request) *web.Response {
	user, err := model.Find[User](r, r.PathValue("id"))
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, &user, false); err != nil {
		return web.Fail(err)
	}

	return web.Text("signed in")
}

// me answers with who is signed in and who impersonates them.
func me(r *web.Request) *web.Response {
	user := r.User[User]()
	if user == nil {
		return web.Text("guest")
	}
	if !impersonate.IsImpersonating(r) {
		return web.Text(user.Name)
	}
	impersonator, err := impersonate.FindImpersonator[User](r)
	if err != nil {
		return web.Fail(err)
	}

	return web.Text(fmt.Sprintf("%s, impersonated by %s (%s)", user.Name, impersonator.Name, impersonate.ImpersonatorID(r)))
}

// can answers what the helpers say about the user with the ID in the path.
func can(r *web.Request) *web.Response {
	user, err := model.Find[User](r, r.PathValue("id"))
	if err != nil {
		return web.Fail(err)
	}

	return web.Text(fmt.Sprintf("can impersonate: %v, can be impersonated: %v", impersonate.CanImpersonate[User](r), impersonate.CanBeImpersonated(r, &user)))
}

// take and leave call the package's functions directly, not through its
// routes.
func take(r *web.Request) *web.Response {
	user, err := model.Find[User](r, r.PathValue("id"))
	if err != nil {
		return web.Fail(err)
	}
	if err := impersonate.Take(r, &user); err != nil {
		return web.Fail(err)
	}

	return web.Text("taken")
}

func leave(r *web.Request) *web.Response {
	if err := impersonate.Leave[User](r); err != nil {
		return web.Fail(err)
	}

	return web.Text("left")
}

func newApp(t testing.TB, configure ...func(cfg *impersonate.Config)) *laraveltest.Client {
	t.Helper()

	return newAppWith(t, impersonate.New[User](configure...))
}

func newAppWith(t testing.TB, pkg *impersonate.Impersonate[User], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{pkg},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Middleware(auth.Session[User]{}).Group(func(route *routing.Router) {
					route.Get("/login/{id}", login)
					route.Get("/me", me)
					route.Get("/can/{id}", can)
					route.Get("/dashboard", me).Name("dashboard")
					route.Get("/take/{id}", take)
					route.Get("/leave", leave)
					route.Get("/impersonator", func(r *web.Request) *web.Response {
						impersonator, err := impersonate.FindImpersonator[User](r)
						if err != nil || impersonator == nil {
							return web.Text(fmt.Sprintf("none %q %v", impersonate.ImpersonatorID(r), err))
						}

						return web.Text(impersonator.Name)
					})
					route.Get("/session/{key}", func(r *web.Request) *web.Response {
						return web.Text(fmt.Sprint(r.Session().Has(r.PathValue("key"))))
					})
					route.Get("/password", func(r *web.Request) *web.Response {
						if err := auth.UpdatePassword(r, "new password"); err != nil {
							return web.Fail(err)
						}

						return web.Text("changed")
					})
					route.Get("/regenerate", func(r *web.Request) *web.Response {
						r.Session().Regenerate()

						return web.Text("regenerated")
					})
					// legacy drops what v0.1.0 didn't store from the
					// impersonation.
					route.Get("/legacy", func(r *web.Request) *web.Response {
						s, _ := r.Session().Value[map[string]any]("impersonated_by")
						delete(s, "password")
						r.Session().Put("impersonated_by", s)

						return web.Text("legacy")
					})
					route.Get("/take-nil", func(r *web.Request) *web.Response {
						if err := impersonate.Take[User](r, nil); err != nil {
							return web.Fail(err)
						}

						return web.Text("taken")
					})
					route.Get("/can-nil", func(r *web.Request) *web.Response {
						return web.Text(fmt.Sprint(impersonate.CanBeImpersonated[User](r, nil)))
					})
					route.Middleware(impersonate.Protect{}).Get("/billing", me)
					impersonate.Routes[User](route)
				})
			},
		},
	}, with...)
}

func createUser(t testing.TB, client *laraveltest.Client, user User) User {
	t.Helper()

	if err := model.Create(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return user
}

// people creates an admin, a customer, a protected user, and another admin.
func people(t testing.TB, client *laraveltest.Client) (admin, customer, protected, otherAdmin User) {
	t.Helper()

	return createUser(t, client, User{Name: "Taylor", Admin: true, Password: "hash-taylor"}),
		createUser(t, client, User{Name: "Jess", Password: "hash-jess"}),
		createUser(t, client, User{Name: "Abigail", Protected: true}),
		createUser(t, client, User{Name: "Nuno", Admin: true})
}

func path(format string, user User) string {
	return fmt.Sprintf(format, user.ID)
}
