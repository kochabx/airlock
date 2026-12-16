package httpserver

import (
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// P0-12: a shared counter allows the same sustained rate as the local
// token bucket it replaces.
func TestSharedWindowMatchesLocalRate(t *testing.T) {
	for _, c := range []struct {
		every rate.Limit
		burst int
		want  time.Duration
	}{
		{rate.Limit(20.0 / 3600), 5, 15 * time.Minute}, // /oauth/register: 20/h
		{rate.Limit(1), 20, 20 * time.Second},          // /oauth/token: 60/min
		{rate.Limit(10), 40, 4 * time.Second},          // admin plane: 10/s
	} {
		got := SharedWindow(c.every, c.burst)
		if d := got - c.want; d < -time.Millisecond || d > time.Millisecond {
			t.Errorf("SharedWindow(%v, %d) = %v, want %v", c.every, c.burst, got, c.want)
		}
	}
}
