package manage

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// UpstreamsService manages dynamic upstreams, validation, history, and runner integration.
type UpstreamsService struct {
	Store        brokercp.UpstreamStore
	Catalog      brokercp.CapabilityStore
	StaticCfg    func() controlplane.Config
	LiveCfg      func() controlplane.Config
	HasRunner    func() bool
	Runner       func() brokercp.RunnerClient
	WriteAudit   func(ctx context.Context, event audit.Event)
	RequestSync  func(reason string, kinds ...brokercp.PendingKind)
	MaxUpstreams int
}

func (s *UpstreamsService) liveConfig() controlplane.Config {
	if s.LiveCfg != nil {
		return s.LiveCfg()
	}
	if s.StaticCfg != nil {
		return s.StaticCfg()
	}
	return controlplane.Config{}
}

func (s *UpstreamsService) maxUpstreams() int {
	if s.MaxUpstreams > 0 {
		return s.MaxUpstreams
	}
	return DefaultMaxDynamicUpstreams
}

func (s *UpstreamsService) ensureStore() error {
	if s.Store == nil {
		return brokercp.ErrUpstreamDisabled
	}
	return nil
}

func (s *UpstreamsService) isStatic(name string) bool {
	if s.StaticCfg == nil {
		return false
	}
	_, ok := s.StaticCfg().Upstreams[name]
	return ok
}

func (s *UpstreamsService) hasRunner() bool {
	return s.HasRunner != nil && s.HasRunner()
}

// Capabilities reports what dynamic upstream features are available on this gateway.
func (s *UpstreamsService) Capabilities(ctx context.Context) brokercp.UpstreamCapabilities {
	enabled := s.Store != nil
	var isolated, encrypted bool
	var driver string
	if enabled {
		encrypted = s.Store.HasEncryption()
	}
	if s.Runner != nil {
		if rc := s.Runner(); rc != nil {
			if rcaps, err := rc.Capabilities(ctx); err == nil {
				driver = rcaps.Driver
				isolated = rcaps.IsolatedNetwork
			}
		}
	}
	return brokercp.UpstreamCapabilities{
		Enabled:           enabled,
		ContainerEnabled:  enabled && s.hasRunner(),
		RunnerDriver:      driver,
		IsolatedNetwork:   isolated,
		EncryptionEnabled: encrypted,
		MaxUpstreams:      s.maxUpstreams(),
	}
}

// List returns all DB-managed upstreams (without secret values).
func (s *UpstreamsService) List(ctx context.Context) ([]brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	records, err := s.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range records {
		if s.isStatic(records[i].Name) {
			records[i].Shadowed = true
		}
	}
	return records, nil
}

// Get returns one DB-managed upstream by name.
func (s *UpstreamsService) Get(ctx context.Context, name string) (brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	rec, err := s.Store.Get(ctx, name)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if s.isStatic(name) {
		rec.Shadowed = true
	}
	return rec, nil
}

// Create validates and persists a new DB-managed upstream.
func (s *UpstreamsService) Create(
	ctx context.Context,
	name string,
	enabled bool,
	u controlplane.Upstream,
	secretKV map[string]string,
	actor string,
) (brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if s.isStatic(name) {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamStaticConflict
	}
	if err := controlplane.ValidateDynamicUpstream(s.liveConfig(), name, &u); err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: %w", brokercp.ErrUpstreamInvalid, err)
	}
	if u.Transport == broker.TransportStdio && !s.hasRunner() {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner (set AIRLOCK_RUNNER_ENDPOINT)", brokercp.ErrUpstreamInvalid)
	}
	if len(secretKV) > 0 && !s.Store.HasEncryption() {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamEncryptionRequired
	}
	uJSON, err := MarshalDynamicUpstream(u)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	rec := brokercp.UpstreamRecord{
		Name:        name,
		Enabled:     enabled,
		ImageDigest: u.PinnedDigest,
		Upstream:    uJSON,
	}
	created, err := s.Store.Create(ctx, rec, secretKV, actor, s.maxUpstreams())
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	s.auditChange(ctx, actor, broker.OutcomeUpstreamCreated, name, fmt.Sprintf("transport=%s enabled=%v", u.Transport, enabled))
	s.syncAfterChange()
	return created, nil
}

// Update validates and CAS-updates a DB-managed upstream.
func (s *UpstreamsService) Update(
	ctx context.Context,
	name string,
	expectedVersion int64,
	enabled bool,
	u controlplane.Upstream,
	secretAction brokercp.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
) (brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if s.isStatic(name) {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamStaticConflict
	}
	if err := controlplane.ValidateDynamicUpstream(s.liveConfig(), name, &u); err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: %w", brokercp.ErrUpstreamInvalid, err)
	}
	if u.Transport == broker.TransportStdio && !s.hasRunner() {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner (set AIRLOCK_RUNNER_ENDPOINT)", brokercp.ErrUpstreamInvalid)
	}
	if len(secretUpdates) > 0 && !s.Store.HasEncryption() {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamEncryptionRequired
	}
	uJSON, err := MarshalDynamicUpstream(u)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	rec := brokercp.UpstreamRecord{
		Name:        name,
		Enabled:     enabled,
		ImageDigest: u.PinnedDigest,
		Upstream:    uJSON,
	}
	update := s.Store.UpdateImage
	if rec.ImageDigest == "" && u.Transport == broker.TransportStdio && u.Container != nil {
		current, err := s.Store.Get(ctx, name)
		if err != nil {
			return brokercp.UpstreamRecord{}, err
		}
		old, err := UnmarshalDynamicUpstream(current.Upstream)
		if err != nil {
			return brokercp.UpstreamRecord{}, err
		}
		if old.Container != nil && old.Container.Image == u.Container.Image {
			update = s.Store.Update
		}
	}
	updated, err := update(ctx, rec, expectedVersion, secretAction, secretUpdates, secretDeletes, actor)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	s.auditChange(ctx, actor, broker.OutcomeUpstreamUpdated, name, fmt.Sprintf("version=%d enabled=%v", updated.Version, enabled))
	s.syncAfterChange()
	return updated, nil
}

// Delete deletes a DB-managed upstream and cascades to any catalog entries
// referencing it.
func (s *UpstreamsService) Delete(ctx context.Context, name, actor string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	if s.isStatic(name) {
		return brokercp.ErrUpstreamStaticConflict
	}
	if err := s.Store.Delete(ctx, name); err != nil {
		return err
	}
	deletedCatalog, cascadeErr := s.deleteUpstreamCatalog(ctx, name)
	detail := ""
	if deletedCatalog > 0 {
		detail = fmt.Sprintf("catalog_deleted=%d", deletedCatalog)
	}
	s.auditChange(ctx, actor, broker.OutcomeUpstreamDeleted, name, detail)
	if deletedCatalog > 0 && s.RequestSync != nil {
		s.RequestSync(brokercp.DomainUpstreams, brokercp.PendingUpstreams, brokercp.PendingCapabilities)
	} else {
		s.syncAfterChange()
	}
	return cascadeErr
}

func (s *UpstreamsService) deleteUpstreamCatalog(ctx context.Context, upstream string) (int, error) {
	if s.Catalog == nil {
		return 0, nil
	}
	var (
		deleted int
		errs    []error
	)
	if tools, err := s.Catalog.ListTools(ctx, upstream, ""); err != nil {
		errs = append(errs, err)
	} else {
		for _, t := range tools {
			if err := s.Catalog.DeleteTool(ctx, t.Upstream, t.Downstream); err != nil && !errors.Is(err, brokercp.ErrToolNotFound) {
				errs = append(errs, err)
				continue
			}
			deleted++
		}
	}
	if resources, err := s.Catalog.ListResources(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, r := range resources {
			if r.Upstream != upstream {
				continue
			}
			if err := s.Catalog.DeleteResource(ctx, r.Name, 0); err != nil && !errors.Is(err, brokercp.ErrToolNotFound) {
				errs = append(errs, err)
				continue
			}
			deleted++
		}
	}
	if prompts, err := s.Catalog.ListPrompts(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, p := range prompts {
			if p.Upstream != upstream {
				continue
			}
			if err := s.Catalog.DeletePrompt(ctx, p.Name, 0); err != nil && !errors.Is(err, brokercp.ErrToolNotFound) {
				errs = append(errs, err)
				continue
			}
			deleted++
		}
	}
	return deleted, errors.Join(errs...)
}

// Upgrade records the desired image and schedules digest resolution.
func (s *UpstreamsService) Upgrade(ctx context.Context, name, newImage, actor string) (brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if s.isStatic(name) {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamStaticConflict
	}
	rec, err := s.Store.Get(ctx, name)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	u, err := UnmarshalDynamicUpstream(rec.Upstream)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if u.Transport != broker.TransportStdio || u.Container == nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: upgrade is only supported for stdio container upstreams",
			brokercp.ErrUpstreamInvalid)
	}
	if !s.hasRunner() {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner", brokercp.ErrUpstreamInvalid)
	}
	if newImage != "" {
		u.Container.Image = newImage
	}
	if err := controlplane.ValidateDynamicUpstream(s.liveConfig(), name, &u); err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: %w", brokercp.ErrUpstreamInvalid, err)
	}
	raw, err := MarshalDynamicUpstream(u)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	rec.Upstream = raw
	rec.ImageDigest = ""
	updated, err := s.Store.UpdateImage(ctx, rec, rec.Version, brokercp.SecretKeep, nil, nil, actor)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	s.auditChange(ctx, actor, broker.OutcomeUpstreamUpgraded, name, "image="+u.Container.Image)
	s.syncAfterChange()
	return updated, nil
}

// ListHistory returns version history for a DB-managed upstream.
func (s *UpstreamsService) ListHistory(ctx context.Context, name string) ([]brokercp.UpstreamHistoryEntry, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListHistory(ctx, name)
}

// Rollback rolls back a DB-managed upstream to a historical version.
func (s *UpstreamsService) Rollback(ctx context.Context, name string, targetVersion int64, actor string) (brokercp.UpstreamRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	if s.isStatic(name) {
		return brokercp.UpstreamRecord{}, brokercp.ErrUpstreamStaticConflict
	}
	rec, err := s.Store.Rollback(ctx, name, targetVersion, actor)
	if err != nil {
		return brokercp.UpstreamRecord{}, err
	}
	s.auditChange(ctx, actor, broker.OutcomeUpstreamRolledBack, name, fmt.Sprintf("target=%d version=%d", targetVersion, rec.Version))
	s.syncAfterChange()
	return rec, nil
}

func (s *UpstreamsService) syncAfterChange() {
	if s.RequestSync != nil {
		s.RequestSync(brokercp.DomainUpstreams, brokercp.PendingUpstreams)
	}
}

func (s *UpstreamsService) auditChange(ctx context.Context, actor, action, name, detail string) {
	if s.WriteAudit == nil {
		return
	}
	actx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()
	s.WriteAudit(actx, audit.Event{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: actor,
		Agent:     broker.AgentConsole,
		Tool:      "upstream/" + name,
		Decision:  broker.DecisionAllow,
		Reason:    detail,
		Result:    action,
	})
}
