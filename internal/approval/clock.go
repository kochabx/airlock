package approval

import "time"

// Clock reads the current time. The zero value is time.Now, so stores and
// desks work unconfigured while tests can pin time without sleeping.
type Clock func() time.Time

// Now returns c's time, or the wall clock when c is nil.
func (c Clock) Now() time.Time {
	if c == nil {
		return time.Now()
	}
	return c()
}
