package protocol

import (
	"context"
	"errors"
	"iter"
	"slices"
)

const maxStreamChannels = 256

// StreamChannel retains one overlap buffer and the frame used to emit its tail.
type StreamChannel struct {
	StreamScrubber
	Template map[string]any
	Event    string
}

// MultiChannelScrubber keeps incremental fields isolated and flushes them in
// first-seen order. It is owned by a single response stream.
type MultiChannelScrubber struct {
	channels map[string]*StreamChannel
	order    []string
}

func (m *MultiChannelScrubber) Channel(
	ctx context.Context, scrub ContentScrubber, opts TextScrubOptions, name, event string, template map[string]any,
) (*StreamChannel, error) {
	ch := m.channels[name]
	if ch == nil {
		if len(m.channels) >= maxStreamChannels {
			return nil, errors.New("too many SSE stream channels")
		}
		window, err := scrub.NewStreamScrubber(ctx, opts)
		if err != nil {
			return nil, err
		}
		if window == nil {
			return nil, errors.New("stream scrubber unavailable")
		}
		ch = &StreamChannel{StreamScrubber: window}
		if m.channels == nil {
			m.channels = make(map[string]*StreamChannel)
		}
		m.channels[name] = ch
		m.order = append(m.order, name)
	}
	ch.Event = event
	if template != nil && ch.Template == nil {
		ch.Template = CloneJSON(template).(map[string]any)
	}
	return ch, nil
}

func (m *MultiChannelScrubber) Delete(name string) {
	delete(m.channels, name)
	m.order = slices.DeleteFunc(m.order, func(key string) bool { return key == name })
}

func (m *MultiChannelScrubber) Channels() iter.Seq2[string, *StreamChannel] {
	return func(yield func(string, *StreamChannel) bool) {
		for _, name := range m.order {
			if !yield(name, m.channels[name]) {
				return
			}
		}
	}
}

func (m *MultiChannelScrubber) Clear() { *m = MultiChannelScrubber{} }
