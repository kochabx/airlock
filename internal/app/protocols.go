package app

import (
	"context"
	"log/slog"
	"net/http"
	"reflect"

	"github.com/kochabx/airlock/internal/a2a"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/llm"
)

// protocols are the A2A gateway and LLM proxy one configuration builds.
// A reload builds a new set beside the live one (reusing a part whose
// section did not change) and swaps it in with the runtime.
type protocols struct {
	roles  map[string]controlplane.Role
	a2aCfg *controlplane.A2A
	llmCfg *controlplane.LLM
	a2a    *a2a.Gateway
	llm    *llm.Proxy
}

// protocolEnv is what building protocols needs beyond the configuration;
// it exists once the HTTP server is being assembled.
type protocolEnv struct {
	initial *protocols
	ctx     context.Context
	sink    broker.AuditSink
	logger  *slog.Logger
}

// closeUnshared closes the parts of p that keep is not also serving.
func (p *protocols) closeUnshared(keep *protocols) {
	if p == nil {
		return
	}
	if p.a2a != nil && (keep == nil || keep.a2a != p.a2a) {
		p.a2a.Close()
	}
	if p.llm != nil && (keep == nil || keep.llm != p.llm) {
		p.llm.Close()
	}
}

// buildProtocols builds the protocol handlers cfg enables, reusing prev's
// A2A gateway or LLM proxy when its section is unchanged. On error nothing
// it started is left running.
func (gw *Gateway) buildProtocols(env protocolEnv, cfg controlplane.Config, prev *protocols) (_ *protocols, err error) {
	next := &protocols{roles: cfg.Roles, a2aCfg: cfg.A2A, llmCfg: cfg.LLM}
	defer func() {
		if err != nil {
			next.closeUnshared(prev)
		}
	}()
	if prev != nil && reflect.DeepEqual(prev.roles, cfg.Roles) && reflect.DeepEqual(prev.a2aCfg, cfg.A2A) {
		next.a2a = prev.a2a
	} else if next.a2a, err = newA2AGateway(env.ctx, cfg, gw, env.sink, env.logger); err != nil {
		return nil, err
	}
	if prev != nil && reflect.DeepEqual(prev.roles, cfg.Roles) && reflect.DeepEqual(prev.llmCfg, cfg.LLM) {
		next.llm = prev.llm
	} else if next.llm, err = newLLMProxy(cfg, gw, env.sink, env.logger); err != nil {
		return nil, err
	}
	return next, nil
}

// startProtocols builds the first protocol set and records env for
// reloads; the live set is closed at shutdown.
func (gw *Gateway) startProtocols(env protocolEnv, cfg controlplane.Config) (*protocols, error) {
	p, err := gw.buildProtocols(env, cfg, nil)
	if err != nil {
		return nil, err
	}
	gw.protocols.Store(p)
	env.initial = p
	gw.protocolEnv.Store(&env)
	gw.stops = append(gw.stops, func() { gw.protocols.Load().closeUnshared(nil) })
	return p, nil
}

// swapProtocols makes rt's protocol set live and retires the previous one
// after the drain grace.
func (gw *Gateway) swapProtocols(rt *runtime) {
	next := rt.protocols
	if next == nil {
		return
	}
	prev := gw.protocols.Swap(next)
	if prev != nil && prev != next {
		gw.drain(func() { prev.closeUnshared(next) }, drainMinimum)
	}
}

// protocolHandler serves through the live protocol set, so a reload takes
// effect without remounting routes.
type protocolHandler func(*protocols) http.Handler

func (gw *Gateway) protocolSet(rt *runtime) *protocols {
	if rt.protocols != nil {
		return rt.protocols
	}
	if env := gw.protocolEnv.Load(); env != nil {
		return env.initial
	}
	return nil
}

func (gw *Gateway) pinProtocol(pick protocolHandler) func(context.Context) (context.Context, bool) {
	return func(ctx context.Context) (context.Context, bool) {
		rt := gw.rt()
		p := gw.protocolSet(rt)
		return context.WithValue(ctx, callRuntimeKey{}, rt), p != nil && pick(p) != nil
	}
}

func (gw *Gateway) protocolHandler(pick protocolHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt := gw.callRuntime(r.Context())
		if p := gw.protocolSet(rt); p != nil {
			if h := pick(p); h != nil {
				h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callRuntimeKey{}, rt)))
				return
			}
		}
		http.NotFound(w, r)
	})
}

// a2aHandler and llmHandler avoid a typed-nil http.Handler.
func a2aHandler(p *protocols) http.Handler {
	if p.a2a == nil {
		return nil
	}
	return p.a2a
}

func llmHandler(p *protocols) http.Handler {
	if p.llm == nil {
		return nil
	}
	return p.llm
}
