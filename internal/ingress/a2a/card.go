package a2a

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

const (
	driftUpstreamPrefix = "a2a:"
	driftCardTool       = "agent-card.json"
	maxCardBytes        = 1 << 20 // 1 MiB
)

// HashCard returns the canonical SHA-256 hex digest of an AgentCard.
func HashCard(card AgentCard) (string, error) {
	raw := jsontext.Value(slices.Clone(card.raw))
	if len(raw) == 0 {
		encoded, err := json.Marshal(card)
		if err != nil {
			return "", err
		}
		raw = encoded
	}
	if err := raw.Canonicalize(); err != nil {
		return "", err
	}

	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (g *Gateway) fetchCard(ctx context.Context, name string, agent *agentState) (AgentCard, error) {
	if agent.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, agent.timeout)
		defer cancel()
	}
	base, err := url.Parse(agent.cfg.Endpoint)
	if err != nil {
		return AgentCard{}, err
	}
	cardURL := base.ResolveReference(&url.URL{Path: AgentCardPath})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cardURL.String(), nil)
	if err != nil {
		return AgentCard{}, err
	}
	if agent.cfg.SecretRef != "" && g.Secrets != nil {
		lease, release, err := g.Secrets.Lease(ctx, broker.Principal{Subject: "airlock-a2a"}, agent.cfg.SecretRef)
		if err != nil {
			return AgentCard{}, err
		}
		if release != nil {
			defer func() { _ = release(context.WithoutCancel(ctx)) }()
		}
		if tok := protocol.LeaseToken(lease); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := agent.client.Do(req)
	if err != nil {
		return AgentCard{}, err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return AgentCard{}, fmt.Errorf("agent %q card HTTP %d", name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCardBytes+1))
	if err != nil {
		return AgentCard{}, err
	}
	if len(body) > maxCardBytes {
		return AgentCard{}, fmt.Errorf("agent %q card exceeds %d bytes", name, maxCardBytes)
	}
	var card AgentCard
	if err := json.Unmarshal(body, &card); err != nil {
		return AgentCard{}, fmt.Errorf("agent %q card decode: %w", name, err)
	}
	if _, err := card.endpoint(agent.cfg.Endpoint); err != nil {
		return AgentCard{}, err
	}
	card.raw = body
	return card, nil
}

func (card AgentCard) endpoint(configured string) (string, error) {
	base, err := url.Parse(configured)
	if err != nil {
		return "", err
	}
	for _, iface := range card.SupportedInterfaces {
		if iface.ProtocolVersion != ProtocolVersion || iface.ProtocolBinding != "JSONRPC" {
			continue
		}
		target, err := url.Parse(iface.URL)
		if err == nil && target.Scheme == base.Scheme && strings.EqualFold(target.Host, base.Host) &&
			target.User == nil && target.Fragment == "" {
			return target.String(), nil
		}
	}
	return "", fmt.Errorf("agent card must advertise an A2A %s JSON-RPC interface on the configured origin", ProtocolVersion)
}

// CheckCards fetches and verifies every downstream AgentCard against its
// pinned/initial hash. Any mismatch pauses the agent and reports a DriftMark.
func (g *Gateway) CheckCards(ctx context.Context) {
	for _, name := range g.agentNames() {
		g.checkCard(ctx, name, g.agents[name])
	}
}

func (g *Gateway) checkCard(ctx context.Context, name string, agent *agentState) {
	card, err := g.fetchCard(ctx, name, agent)
	if err != nil {
		g.logger().Warn("a2a card fetch failed", "agent", name, "error", err)
		return
	}
	hash, err := HashCard(card)
	if err != nil {
		return
	}
	agent.mu.Lock()
	expected := agent.pinnedHash
	if expected == "" {
		// Pin on first observation when no static pinnedCardHash was set.
		agent.pinnedHash = hash
		agent.card = card
		agent.mu.Unlock()
		return
	}
	if hash != expected {
		agent.driftPaused = true
		agent.mu.Unlock()
		g.logger().Warn("a2a agent card drift detected; pausing agent",
			"agent", name, "expected", expected, "actual", hash)
		if g.Drift != nil {
			_ = g.Drift.Report(ctx, broker.DriftMark{
				Upstream: driftUpstreamPrefix + name,
				Tool:     driftCardTool,
				Expected: expected,
				Actual:   hash,
			})
		}
		return
	}
	agent.card = card
	agent.mu.Unlock()
}

// Start launches background AgentCard drift polling and DriftStore watch
// synchronization. Call Close to stop background workers.
func (g *Gateway) Start(ctx context.Context) {
	g.startOnce.Do(func() {
		bg, cancel := context.WithCancel(ctx)
		g.cancel = cancel
		if g.Drift != nil {
			// Marks reported before this replica started still pause.
			for name, agent := range g.agents {
				marks, err := g.Drift.Marks(bg, driftUpstreamPrefix+name)
				if err != nil {
					g.logger().Warn("a2a drift marks unavailable at start", "agent", name, "error", err)
				}
				if err != nil || len(marks) > 0 {
					agent.mu.Lock()
					agent.driftPaused = true
					agent.mu.Unlock()
				}
			}
			g.wg.Go(func() {
				for bg.Err() == nil {
					if err := g.Drift.Watch(bg, g.applyDriftMark); err != nil && bg.Err() == nil {
						g.logger().Warn("a2a drift watch interrupted", "error", err)
					}
					select {
					case <-bg.Done():
					case <-time.After(time.Second):
					}
				}
			})
		}
		if g.cfg.CardPollSeconds > 0 {
			g.wg.Go(func() {
				g.CheckCards(bg)
				ticker := time.NewTicker(time.Duration(g.cfg.CardPollSeconds) * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-bg.Done():
						return
					case <-ticker.C:
						g.CheckCards(bg)
					}
				}
			})
		}
	})
}

func (g *Gateway) applyDriftMark(mark broker.DriftMark) {
	name, ok := strings.CutPrefix(mark.Upstream, driftUpstreamPrefix)
	if !ok {
		return
	}
	agent := g.agents[name]
	if agent == nil {
		return
	}
	agent.mu.Lock()
	agent.driftPaused = mark.Tool != ""
	agent.mu.Unlock()
}

// Close stops background card polling and drift watching.
func (g *Gateway) Close() {
	if g.cancel != nil {
		g.cancel()
	}
	g.wg.Wait()
	for _, agent := range g.agents {
		if agent.client != nil {
			agent.client.CloseIdleConnections()
		}
	}
}

// aggregatedCard builds the principal-filtered AgentCard for /.well-known/agent-card.json.
func (g *Gateway) aggregatedCard(p broker.Principal, publicURL string) AgentCard {
	card := AgentCard{
		Name:                "airlock-a2a-gateway",
		Description:         "Airlock governed A2A gateway",
		SupportedInterfaces: []AgentInterface{},
		DefaultInputModes:   []string{"text/plain", "application/json"},
		DefaultOutputModes:  []string{"text/plain", "application/json"},
		Version:             "1.0",
		Capabilities:        &CardCap{Streaming: true},
		Skills:              []Skill{},
	}
	for _, name := range g.agentNames() {
		agent := g.agents[name]
		meta := agent.bindingMeta(name)
		if !broker.Visible(meta, p) {
			continue
		}
		agent.mu.RLock()
		paused := agent.driftPaused
		downstreamCard := agent.card
		agent.mu.RUnlock()
		if paused {
			continue
		}
		if publicURL != "" {
			card.SupportedInterfaces = append(card.SupportedInterfaces, AgentInterface{
				URL:             strings.TrimRight(publicURL, "/") + "/a2a/" + url.PathEscape(name),
				ProtocolBinding: "JSONRPC", ProtocolVersion: ProtocolVersion,
			})
		}
		if len(downstreamCard.Skills) == 0 {
			card.Skills = append(card.Skills, Skill{
				ID:          name,
				Name:        name,
				Description: downstreamCard.Description,
				Tags:        []string{},
			})
			continue
		}
		for _, sk := range downstreamCard.Skills {
			card.Skills = append(card.Skills, Skill{
				ID:          name + "." + sk.ID,
				Name:        sk.Name,
				Description: sk.Description,
				Tags:        slices.Clone(sk.Tags),
			})
		}
	}
	return card
}

func (g *Gateway) agentNames() []string {
	names := make([]string, 0, len(g.agents))
	for name := range g.agents {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

type agentState struct {
	cfg     AgentConfig
	client  *http.Client
	timeout time.Duration

	mu          sync.RWMutex
	pinnedHash  string
	card        AgentCard
	driftPaused bool
}

func (a *agentState) isPaused() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.driftPaused
}

func (a *agentState) bindingMeta(name string) broker.BindingMeta {
	access := a.cfg.Access
	if access == "" {
		access = broker.AccessWrite
	}
	return broker.BindingMeta{
		Kind:      broker.KindA2A,
		Name:      name,
		Access:    access,
		Scope:     broker.ScopeUpstream,
		Impact:    a.cfg.Impact,
		Approval:  a.cfg.Approval,
		Connector: driftUpstreamPrefix + name,
		SecretRef: a.cfg.SecretRef,
		Roles:     a.cfg.Roles,
	}
}
