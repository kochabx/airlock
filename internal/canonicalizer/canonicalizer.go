package canonicalizer

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sync"

	"airlock/internal/broker"
)

// Asset is trusted inventory metadata. It is the only source of a target's
// environment; tool arguments can name an asset but never describe it.
type Asset struct {
	ID          string            `json:"id"`
	Environment string            `json:"environment"`
	OwnerTeam   string            `json:"ownerTeam"`
	Criticality string            `json:"criticality"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// Inventory resolves asset identifiers (hosts, clusters, databases).
type Inventory interface {
	Lookup(ctx context.Context, id string) (Asset, bool, error)
}

// FileInventory serves assets from a YAML file of the form {assets: {id: {...}}}.
type FileInventory struct {
	mu     sync.RWMutex
	assets map[string]Asset
}

// NewInventory builds an inventory from decoded assets. The composition
// root reads the assets file with the shared configuration loader.
func NewInventory(assets map[string]Asset) (*FileInventory, error) {
	inventory := &FileInventory{assets: map[string]Asset{}}
	for id, asset := range assets {
		asset.ID = id
		if asset.Environment == "" {
			return nil, fmt.Errorf("asset %q has no environment", id)
		}
		inventory.assets[id] = asset
	}
	return inventory, nil
}

func (i *FileInventory) Lookup(_ context.Context, id string) (Asset, bool, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	asset, ok := i.assets[id]
	return asset, ok, nil
}

// Environments lists the distinct environments of the inventory's assets.
func (i *FileInventory) Environments() []string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	var out []string
	for _, asset := range i.assets {
		if !slices.Contains(out, asset.Environment) {
			out = append(out, asset.Environment)
		}
	}
	slices.Sort(out)
	return out
}

// Canonicalizer implements broker.Canonicalizer.
type Canonicalizer struct {
	Inventory Inventory
}

var _ broker.Canonicalizer = Canonicalizer{}

func (c Canonicalizer) Canonicalize(
	ctx context.Context,
	call *broker.Call,
	binding broker.BindingMeta,
) (map[string]any, error) {
	spec := binding.Canonical
	facts := map[string]any{}
	if spec.Kind != "" {
		key, parsed, err := parse(call.Args, spec)
		if err != nil {
			return nil, err
		}
		if facts[key], err = toMap(parsed); err != nil {
			return nil, err
		}
	}
	if spec.AssetArg != "" {
		asset, err := c.asset(ctx, call.Args, spec.AssetArg)
		if err != nil {
			return nil, err
		}
		if facts["asset"], err = toMap(asset); err != nil {
			return nil, err
		}
	}
	return facts, nil
}

// parse runs the canonicalizer spec.Kind names over its argument and returns
// the fact key it is published under (input.facts.<key>) with the result.
func parse(args map[string]any, spec broker.CanonicalSpec) (string, any, error) {
	switch spec.Kind {
	case "shell":
		return parseString(args, spec.Arg, "shell", Shell)
	case "sql":
		return parseString(args, spec.Arg, "sql", func(s string) (any, error) { return SQLDialect(s, spec.Dialect) })
	case "promql":
		return parseString(args, spec.Arg, "query", func(s string) (any, error) { return PromQL(s, spec.RequiredLabels) })
	case "logql":
		return parseString(args, spec.Arg, "query", func(s string) (any, error) { return LogQL(s, spec.RequiredLabels) })
	case "redis":
		return parseValue(args, spec.Arg, "redis", Redis)
	case "k8s_manifest":
		return parseValue(args, spec.Arg, "k8s_manifest", Manifest)
	case "k8s":
		k8s := map[string]any{
			"group":    spec.Group,
			"version":  spec.Version,
			"resource": spec.Resource,
			"verb":     spec.Verb,
		}
		for key, arg := range map[string]string{"namespace": spec.NamespaceArg, "name": spec.NameArg} {
			if arg == "" {
				continue
			}
			value, err := stringArg(args, arg)
			if err != nil {
				return "", nil, err
			}
			k8s[key] = value
		}
		return "k8s", k8s, nil
	default:
		return "", nil, fmt.Errorf("unknown canonicalizer %q", spec.Kind)
	}
}

// parseString applies fn to the string argument name.
func parseString[T any](args map[string]any, name, key string, fn func(string) (T, error)) (string, any, error) {
	source, err := stringArg(args, name)
	if err != nil {
		return "", nil, err
	}
	parsed, err := fn(source)
	return key, parsed, err
}

// parseValue applies fn to the argument name, whatever its JSON type.
func parseValue[T any](args map[string]any, name, key string, fn func(any) (T, error)) (string, any, error) {
	value, ok := args[name]
	if !ok {
		return "", nil, illegal("argument %q is required", name)
	}
	parsed, err := fn(value)
	return key, parsed, err
}

// asset resolves the asset ID in argument name against the inventory.
func (c Canonicalizer) asset(ctx context.Context, args map[string]any, name string) (Asset, error) {
	id, err := stringArg(args, name)
	if err != nil {
		return Asset{}, err
	}
	if c.Inventory == nil {
		return Asset{}, illegal("no asset inventory is configured")
	}
	asset, ok, err := c.Inventory.Lookup(ctx, id)
	if err != nil {
		return Asset{}, err
	}
	if !ok {
		return Asset{}, illegal("unknown asset %q", id)
	}
	asset.ID = id
	return asset, nil
}

func stringArg(args map[string]any, name string) (string, error) {
	value, ok := args[name].(string)
	if !ok {
		return "", illegal("argument %q must be a string", name)
	}
	return value, nil
}

func toMap(value any) (map[string]any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// Middleware attaches facts to the call. Commands that cannot be
// canonicalized are rejected before any policy runs.
func Middleware(c broker.Canonicalizer) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			facts, err := c.Canonicalize(ctx, call, call.Binding)
			if err != nil {
				if bad, ok := errors.AsType[*IllegalError](err); ok {
					return nil, broker.Deny(
						broker.OutcomeRejected,
						"canonicalize_rejected",
						"command rejected: "+bad.Reason,
					)
				}
				return nil, broker.Deny(broker.OutcomeRejected, "canonicalize_error", "command could not be analyzed")
			}
			// Keep facts earlier stages recorded (such as the route).
			for k, v := range call.Facts {
				if _, set := facts[k]; !set {
					if facts == nil {
						facts = map[string]any{}
					}
					facts[k] = v
				}
			}
			call.Facts = facts
			return next(ctx, call)
		}
	}
}
