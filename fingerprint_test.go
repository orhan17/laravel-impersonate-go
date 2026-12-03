package impersonate

import (
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
)

func keyBytes(t *testing.T, key string) []byte {
	t.Helper()

	encrypter, err := crypt.New(key, crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}

	return encrypter.Keys()[0]
}

func TestFingerprintsSurviveAKeyRotation(t *testing.T) {
	current, previous, unknown := crypt.GenerateKey(crypt.AES256CBC), crypt.GenerateKey(crypt.AES256CBC), crypt.GenerateKey(crypt.AES256CBC)
	ctx := laraveltest.New(t, laravel.Options{}, laraveltest.Env(map[string]string{
		"APP_KEY":           current,
		"APP_PREVIOUS_KEYS": previous,
	})).Context()
	user := &struct {
		ID       int64
		Password string
	}{ID: 1, Password: "hash"}

	fingerprint, err := fingerprintOf(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	if want := sign(keyBytes(t, current), "hash"); fingerprint != want {
		t.Errorf("fingerprintOf() = %s, want it signed with the current key, %s", fingerprint, want)
	}
	if !fingerprintMatches(ctx, user, sign(keyBytes(t, previous), "hash")) {
		t.Error("a fingerprint signed with the previous key doesn't match")
	}
	if fingerprintMatches(ctx, user, sign(keyBytes(t, unknown), "hash")) {
		t.Error("a fingerprint signed with an unknown key matches")
	}
}

func TestPasswordsMayBePointers(t *testing.T) {
	hash := "hash"
	if got := passwordOf(&struct{ Password *string }{&hash}); got != "hash" {
		t.Errorf("passwordOf() = %q, want %q", got, "hash")
	}
	if got := passwordOf(&struct{ Password *string }{}); got != "" {
		t.Errorf("passwordOf() of a nil password = %q, want it empty", got)
	}
}
