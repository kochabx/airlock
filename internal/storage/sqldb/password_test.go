package sqldb

import (
	"net/url"
	"testing"
)

func TestWithPassword(t *testing.T) {
	const password = `p@ss:/w?rd#'\`
	got, err := WithPassword("postgres://airlock:old@db:5432/airlock?sslmode=verify-full", password)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := u.User.Password(); p != password || u.User.Username() != "airlock" || u.Query().Get("sslmode") != "verify-full" {
		t.Fatalf("url form: %s", got)
	}
	got, err = WithPassword("host=db user=airlock dbname=airlock", password)
	if want := `host=db user=airlock dbname=airlock password='p@ss:/w?rd#\'\\'`; err != nil || got != want {
		t.Fatalf("keyword form: %s, want %s", got, want)
	}
}
