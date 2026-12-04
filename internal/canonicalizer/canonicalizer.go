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
	switch spec.Kind {
	case "":
	case "shell":
		source, err := stringArg(call.Args, spec.Arg)
		if err != nil {
			return nil, err
		}
		shell, err := Shell(source)
		if err != nil {
			return nil, err
		}
		if facts["shell"], err = toMap(shell); err != nil {
			return nil, err
		}
	case "sql":
		source, err := stringArg(call.Args, spec.Arg)
		if err != nil {
			return nil, err
		}
		sql, err := SQLDialect(source, spec.Dialect)
		if err != nil {
			return nil, err
		}
		if facts["sql"], err = toMap(sql); err != nil {
			return nil, err
		}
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
			value, err := stringArg(call.Args, arg)
			if err != nil {
				return nil, err
			}
			k8s[key] = value
		}
		facts["k8s"] = k8s
	case "promql", "logql":
		source, err := stringArg(call.Args, spec.Arg)
		if err != nil {
			return nil, err
		}
		parse := PromQL
		if spec.Kind == "logql" {
			parse = LogQL
		}
		query, err := parse(source, spec.RequiredLabels)
		if err != nil {
			return nil, err
		}
		if facts["query"], err = toMap(query); err != nil {
			return nil, err
		}
	case "redis":
		value, ok := call.Args[spec.Arg]
		if !ok {
			return nil, illegal("argument %q is required", spec.Arg)
		}
		command, err := Redis(value)
		if err != nil {
			return nil, err
		}
		if facts["redis"], err = toMap(command); err != nil {
			return nil, err
		}
	case "k8s_manifest":
		value, ok := call.Args[spec.Arg]
		if !ok {
			return nil, illegal("argument %q is required", spec.Arg)
		}
		manifest, err := Manifest(value)
		if err != nil {
			return nil, err
		}
		if facts["k8s_manifest"], err = toMap(manifest); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown canonicalizer %q", spec.Kind)
	}
	if spec.AssetArg != "" {
		id, err := stringArg(call.Args, spec.AssetArg)
		if err != nil {
			return nil, err
		}
		if c.Inventory == nil {
			return nil, illegal("no asset inventory is configured")
		}
		asset, ok, err := c.Inventory.Lookup(ctx, id)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, illegal("unknown asset %q", id)
		}
		asset.ID = id
		if facts["asset"], err = toMap(asset); err != nil {
			return nil, err
		}
	}
	return facts, nil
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
