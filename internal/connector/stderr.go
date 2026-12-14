package connector

import "time"

// StderrLine is one scrubbed stderr line.
type StderrLine struct {
	// Seq numbers kept lines from 1 per upstream, so a live view can append
	// only what is new since its last poll.
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Line string    `json:"line"`
}

// StderrSnapshot is what status reports for one upstream.
type StderrSnapshot struct {
	Lines     []StderrLine `json:"lines"`
	Dropped   uint64       `json:"dropped,omitempty"`
	Truncated uint64       `json:"truncated,omitempty"`
}
