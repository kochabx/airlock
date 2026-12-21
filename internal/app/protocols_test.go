package app

import (
	"context"
	"log/slog"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
)

// A reload reuses a protocol whose section is unchanged and rebuilds one
// that changed; a discarded build closes only what it created.
func TestBuildProtocolsReusesUnchanged(t *testing.T) {
	gw := &Gateway{}
	env := protocolEnv{ctx: context.Background(), logger: slog.New(slog.DiscardHandler)}
	llmCfg := func(url string) *controlplane.LLM {
		return &controlplane.LLM{
			Providers: map[string]controlplane.LLMProvider{
				"p": {Kind: "openai", BaseURL: url, Sensitivity: "public"},
			},
			Routes: map[string]controlplane.LLMRoute{
				"r": {Targets: []controlplane.LLMTarget{{Provider: "p", Model: "m"}}},
			},
		}
	}
	firstCfg := controlplane.Config{LLM: llmCfg("https://a.example")}
	first, err := gw.startProtocols(env, firstCfg)
	if err != nil {
		t.Fatal(err)
	}
	if first.llm == nil || first.a2a != nil {
		t.Fatalf("first = %+v", first)
	}
	same, err := gw.buildProtocols(env, controlplane.Config{LLM: llmCfg("https://a.example")}, &firstCfg, first)
	if err != nil || same.llm != first.llm {
		t.Fatalf("unchanged section rebuilt: %v", err)
	}
	changed, err := gw.buildProtocols(env, controlplane.Config{LLM: llmCfg("https://b.example")}, &firstCfg, first)
	if err != nil || changed.llm == first.llm || changed.llm == nil {
		t.Fatalf("changed section reused: %v", err)
	}
	gw.swapProtocols(&runtime{protocols: changed})
	if gw.protocols.Load() != changed {
		t.Fatal("swap did not install the new set")
	}
	_ = gw.Close()
}
