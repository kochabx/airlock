package memstore

import (
	"context"
	"encoding/json/v2"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// CatalogStore is an in-memory CatalogStore for development mode and tests.
type CatalogStore struct {
	mu        sync.RWMutex
	tools     map[string]controlplane.ToolRecord
	variants  map[string]controlplane.ToolVariant
	resources map[string]controlplane.ResourceRecord
	prompts   map[string]controlplane.PromptRecord
	meta      map[string]string
	seq       map[string]int64
	committed map[string]int64
	rev       int64
	onChange  func()
}

var _ controlplane.CatalogStore = (*CatalogStore)(nil)

func NewCatalogStore() *CatalogStore {
	return &CatalogStore{
		tools:     map[string]controlplane.ToolRecord{},
		variants:  map[string]controlplane.ToolVariant{},
		resources: map[string]controlplane.ResourceRecord{},
		prompts:   map[string]controlplane.PromptRecord{},
		meta:      map[string]string{},
		seq:       map[string]int64{},
		committed: map[string]int64{},
		rev:       1,
	}
}

func (s *CatalogStore) SetOnChange(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = fn
}

func (s *CatalogStore) notify() {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func mToolKey(upstream, downstream string) string {
	return upstream + "\x00" + downstream
}

func (s *CatalogStore) ListTools(_ context.Context, upstream string, state controlplane.ToolState) ([]controlplane.ToolRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]controlplane.ToolRecord, 0, len(s.tools))
	for _, t := range s.tools {
		if upstream != "" && t.Upstream != upstream {
			continue
		}
		if state != "" && t.State != state {
			continue
		}
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b controlplane.ToolRecord) int {
		if a.Upstream != b.Upstream {
			if a.Upstream < b.Upstream {
				return -1
			}
			return 1
		}
		if a.Downstream < b.Downstream {
			return -1
		}
		if a.Downstream > b.Downstream {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *CatalogStore) GetTool(_ context.Context, upstream, downstream string) (controlplane.ToolRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tools[mToolKey(upstream, downstream)]
	if !ok {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	return t, nil
}

func (s *CatalogStore) UpsertToolSpec(_ context.Context, upstream, downstream, exposedName string, spec controlplane.ToolSpec, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
	if upstream == "" || downstream == "" {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	if exposedName == "" {
		exposedName = spec.ExposedName
	}
	if exposedName == "" {
		exposedName = upstream + "." + downstream
	}
	spec.ExposedName = exposedName
	now := time.Now().UTC()
	var activeChanged bool
	s.mu.Lock()
	k := mToolKey(upstream, downstream)
	for otherK, other := range s.tools {
		if otherK != k && other.ExposedName == exposedName {
			s.mu.Unlock()
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
	}
	cur, ok := s.tools[k]
	if !ok {
		if expectedVersion != 0 {
			s.mu.Unlock()
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
		cur = controlplane.ToolRecord{
			Upstream:     upstream,
			Downstream:   downstream,
			ExposedName:  exposedName,
			State:        controlplane.ToolDiscovered,
			DiscoveredAt: now,
			Spec:         spec,
			Version:      1,
			UpdatedBy:    actor,
			UpdatedAt:    now,
		}
	} else {
		if expectedVersion != 0 && cur.Version != expectedVersion {
			s.mu.Unlock()
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
		cur.ExposedName = exposedName
		cur.Spec = spec
		cur.Version++
		cur.UpdatedBy = actor
		cur.UpdatedAt = now
		if cur.State == controlplane.ToolActive {
			s.rev++
			activeChanged = true
		}
	}
	s.tools[k] = cur
	s.mu.Unlock()
	if activeChanged {
		s.notify()
	}
	return cur, nil
}

func (s *CatalogStore) approveToolLocked(
	item controlplane.BatchToolItem,
	spec *controlplane.ToolSpec,
	prepare func(controlplane.ToolSpec) (controlplane.ToolSpec, error),
	actor string,
	now time.Time,
) (controlplane.ToolRecord, error) {
	k := mToolKey(item.Upstream, item.Downstream)
	cur, ok := s.tools[k]
	if !ok {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if item.Version != 0 && cur.Version != item.Version {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	targetSHA := cur.PendingSHA256
	targetDesc := cur.PendingDescriptor
	if targetSHA == "" {
		targetSHA = cur.ApprovedSHA256
		targetDesc = cur.ApprovedDescriptor
	}
	if targetSHA == "" {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	if item.SHA256 != "" && item.SHA256 != targetSHA {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	finalSpec := cur.Spec
	if spec != nil {
		finalSpec = *spec
	}
	if prepare != nil {
		var err error
		finalSpec, err = prepare(finalSpec)
		if err != nil {
			return controlplane.ToolRecord{}, err
		}
	}
	newExposed := cur.ExposedName
	if finalSpec.ExposedName != "" {
		newExposed = finalSpec.ExposedName
	} else {
		finalSpec.ExposedName = cur.ExposedName
	}
	for otherK, other := range s.tools {
		if otherK != k && other.ExposedName == newExposed {
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
	}
	cur.Spec = finalSpec
	cur.ExposedName = newExposed
	cur.State = controlplane.ToolActive
	cur.ApprovedSHA256 = targetSHA
	cur.ApprovedDescriptor = targetDesc
	cur.PendingSHA256 = ""
	cur.PendingDescriptor = broker.Descriptor{}
	cur.InjectionSignals = nil
	cur.ApprovedBy = actor
	cur.ApprovedAt = now
	cur.Version++
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	s.tools[k] = cur
	return cur, nil
}

func (s *CatalogStore) ApproveTool(_ context.Context, upstream, downstream, expectedSHA256 string, spec *controlplane.ToolSpec, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	cur, err := s.approveToolLocked(controlplane.BatchToolItem{
		Upstream:   upstream,
		Downstream: downstream,
		SHA256:     expectedSHA256,
		Version:    expectedVersion,
	}, spec, nil, actor, now)
	if err != nil {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, err
	}
	s.rev++
	s.mu.Unlock()
	s.notify()
	return cur, nil
}

func (s *CatalogStore) BatchApproveTools(
	_ context.Context,
	items []controlplane.BatchToolItem,
	actor string,
	prepare func(controlplane.ToolSpec) (controlplane.ToolSpec, error),
) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	now := time.Now().UTC()
	approved := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)

	s.mu.Lock()
	for _, item := range items {
		cur, err := s.approveToolLocked(item, nil, prepare, actor, now)
		if err != nil {
			failed = append(failed, controlplane.BatchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		approved = append(approved, cur)
	}
	if len(approved) > 0 {
		s.rev++
	}
	s.mu.Unlock()
	if len(approved) > 0 {
		s.notify()
	}
	return approved, failed, nil
}

func (s *CatalogStore) setToolStateLocked(
	item controlplane.BatchToolItem,
	state controlplane.ToolState,
	actor string,
	now time.Time,
) (controlplane.ToolRecord, error) {
	k := mToolKey(item.Upstream, item.Downstream)
	cur, ok := s.tools[k]
	if !ok {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if item.Version != 0 && cur.Version != item.Version {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	if state == controlplane.ToolActive && cur.ApprovedSHA256 == "" {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	cur.State = state
	cur.Version++
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	s.tools[k] = cur
	return cur, nil
}

func (s *CatalogStore) SetToolState(_ context.Context, upstream, downstream string, state controlplane.ToolState, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
	if !controlplane.ValidToolState(state) {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	now := time.Now().UTC()
	s.mu.Lock()
	cur, err := s.setToolStateLocked(controlplane.BatchToolItem{
		Upstream:   upstream,
		Downstream: downstream,
		Version:    expectedVersion,
	}, state, actor, now)
	if err != nil {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, err
	}
	s.rev++
	s.mu.Unlock()
	s.notify()
	return cur, nil
}

func (s *CatalogStore) BatchSetToolState(
	_ context.Context,
	items []controlplane.BatchToolItem,
	state controlplane.ToolState,
	actor string,
) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	if !controlplane.ValidToolState(state) {
		return nil, nil, controlplane.ErrToolInvalid
	}
	now := time.Now().UTC()
	updated := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)

	s.mu.Lock()
	for _, item := range items {
		cur, err := s.setToolStateLocked(item, state, actor, now)
		if err != nil {
			failed = append(failed, controlplane.BatchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		updated = append(updated, cur)
	}
	if len(updated) > 0 {
		s.rev++
	}
	s.mu.Unlock()
	if len(updated) > 0 {
		s.notify()
	}
	return updated, failed, nil
}

func (s *CatalogStore) DeleteTool(_ context.Context, upstream, downstream string) error {
	s.mu.Lock()
	k := mToolKey(upstream, downstream)
	if _, ok := s.tools[k]; !ok {
		s.mu.Unlock()
		return controlplane.ErrToolNotFound
	}
	delete(s.tools, k)
	for vn, v := range s.variants {
		if v.Upstream == upstream && v.Downstream == downstream {
			delete(s.variants, vn)
		}
	}
	s.rev++
	s.mu.Unlock()
	s.notify()
	return nil
}

func (s *CatalogStore) BeginScan(_ context.Context, upstream string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq[upstream]++
	return s.seq[upstream], nil
}

func (s *CatalogStore) CommitScan(
	_ context.Context,
	upstream string,
	seq int64,
	tools []broker.Descriptor,
	signals func(broker.Descriptor) []string,
	autoApprove bool,
) (added, drifted, approved int, err error) {
	now := time.Now().UTC()
	s.mu.Lock()
	if seq <= s.committed[upstream] || seq > s.seq[upstream] {
		s.mu.Unlock()
		return 0, 0, 0, nil
	}
	s.committed[upstream] = seq
	var wildcardSpec *controlplane.ToolSpec
	if raw, ok := s.meta[controlplane.SeedDefaultMetaPrefix+upstream]; ok {
		var spec controlplane.ToolSpec
		if err := json.Unmarshal([]byte(raw), &spec); err == nil {
			wildcardSpec = &spec
		}
	}
	var changedCatalog bool
	for _, d := range tools {
		sha, err := broker.Fingerprint(d)
		if err != nil {
			s.mu.Unlock()
			return 0, 0, 0, err
		}
		k := mToolKey(upstream, d.Name)
		cur, exists := s.tools[k]
		var scanCur *controlplane.ToolScanCurrent
		if exists {
			scanCur = &controlplane.ToolScanCurrent{
				State:           cur.State,
				ApprovedSHA256:  cur.ApprovedSHA256,
				PendingSHA256:   cur.PendingSHA256,
				SeedAutoApprove: cur.Spec.AutoApproveFirst,
			}
		}
		outcome := controlplane.EvaluateToolScan(sha, scanCur, autoApprove)
		if outcome.Action == controlplane.ToolScanNone {
			continue
		}
		var sigs []string
		if signals != nil {
			sigs = signals(d)
		}
		if outcome.Action == controlplane.ToolScanApproveSeed && len(sigs) > 0 {
			outcome = controlplane.ToolScanOutcome{Action: controlplane.ToolScanUpdatePending, Added: 1}
		}
		var insertSpec *controlplane.ToolSpec
		var insertActor string
		if outcome.Action == controlplane.ToolScanInsertDiscovered && wildcardSpec != nil {
			spec := *wildcardSpec
			spec.ExposedName = upstream + "." + d.Name
			if spec.Access == "" {
				spec.Access = string(broker.AccessRead)
			}
			insertSpec = &spec
			if wildcardSpec.AutoApproveFirst && len(sigs) == 0 {
				outcome = controlplane.ToolScanOutcome{Action: controlplane.ToolScanInsertActive, Approved: 1, ChangedCatalog: true}
				insertActor = "bootstrap"
			}
		}
		switch outcome.Action {
		case controlplane.ToolScanInsertActive:
			exposed := upstream + "." + d.Name
			spec := controlplane.ToolSpec{ExposedName: exposed, Access: string(broker.AccessRead)}
			if insertSpec != nil {
				spec = *insertSpec
				if spec.ExposedName != "" {
					exposed = spec.ExposedName
				}
			}
			actor := "development-mode"
			if insertActor != "" {
				actor = insertActor
			}
			s.tools[k] = controlplane.ToolRecord{
				Upstream:           upstream,
				Downstream:         d.Name,
				ExposedName:        exposed,
				State:              controlplane.ToolActive,
				ApprovedSHA256:     sha,
				ApprovedDescriptor: d,
				InjectionSignals:   sigs,
				ApprovedBy:         actor,
				ApprovedAt:         now,
				DiscoveredAt:       now,
				Spec:               spec,
				Version:            1,
				UpdatedBy:          actor,
				UpdatedAt:          now,
			}
		case controlplane.ToolScanInsertDiscovered:
			exposed := upstream + "." + d.Name
			spec := controlplane.ToolSpec{ExposedName: exposed}
			if insertSpec != nil {
				spec = *insertSpec
				if spec.ExposedName != "" {
					exposed = spec.ExposedName
				}
			}
			s.tools[k] = controlplane.ToolRecord{
				Upstream:          upstream,
				Downstream:        d.Name,
				ExposedName:       exposed,
				State:             controlplane.ToolDiscovered,
				PendingSHA256:     sha,
				PendingDescriptor: d,
				InjectionSignals:  sigs,
				DiscoveredAt:      now,
				Spec:              spec,
				Version:           1,
				UpdatedAt:         now,
			}
		case controlplane.ToolScanApproveSeed:
			cur.State = controlplane.ToolActive
			cur.ApprovedSHA256 = sha
			cur.ApprovedDescriptor = d
			cur.PendingSHA256 = ""
			cur.PendingDescriptor = broker.Descriptor{}
			cur.InjectionSignals = nil
			cur.ApprovedBy = "bootstrap"
			cur.ApprovedAt = now
			cur.Version++
			cur.UpdatedBy = "bootstrap"
			cur.UpdatedAt = now
			s.tools[k] = cur
		case controlplane.ToolScanClearPending:
			cur.PendingSHA256 = ""
			cur.PendingDescriptor = broker.Descriptor{}
			cur.InjectionSignals = nil
			s.tools[k] = cur
		case controlplane.ToolScanApproveDrift:
			cur.ApprovedSHA256 = sha
			cur.ApprovedDescriptor = d
			cur.PendingSHA256 = ""
			cur.PendingDescriptor = broker.Descriptor{}
			cur.InjectionSignals = sigs
			cur.ApprovedBy = "development-mode"
			cur.ApprovedAt = now
			cur.Version++
			cur.UpdatedAt = now
			s.tools[k] = cur
		case controlplane.ToolScanMarkDrifted:
			cur.State = controlplane.ToolDrifted
			cur.PendingSHA256 = sha
			cur.PendingDescriptor = d
			cur.InjectionSignals = sigs
			cur.Version++
			cur.UpdatedAt = now
			s.tools[k] = cur
		case controlplane.ToolScanRestoreActive:
			cur.State = controlplane.ToolActive
			cur.PendingSHA256 = ""
			cur.PendingDescriptor = broker.Descriptor{}
			cur.InjectionSignals = nil
			cur.Version++
			cur.UpdatedAt = now
			s.tools[k] = cur
		case controlplane.ToolScanUpdatePending:
			cur.PendingSHA256 = sha
			cur.PendingDescriptor = d
			cur.InjectionSignals = sigs
			cur.Version++
			cur.UpdatedAt = now
			s.tools[k] = cur
		case controlplane.ToolScanReopenRejected:
			cur.State = controlplane.ToolDiscovered
			cur.PendingSHA256 = sha
			cur.PendingDescriptor = d
			cur.InjectionSignals = sigs
			cur.Version++
			cur.UpdatedAt = now
			s.tools[k] = cur
		}
		added += outcome.Added
		drifted += outcome.Drifted
		approved += outcome.Approved
		if outcome.ChangedCatalog {
			changedCatalog = true
		}
	}
	if changedCatalog {
		s.rev++
	}
	s.mu.Unlock()
	if added > 0 || drifted > 0 || approved > 0 || changedCatalog {
		s.notify()
	}
	return added, drifted, approved, nil
}

func (s *CatalogStore) ListVariants(_ context.Context, upstream, downstream string) ([]controlplane.ToolVariant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []controlplane.ToolVariant{}
	for _, v := range s.variants {
		if upstream != "" && v.Upstream != upstream {
			continue
		}
		if downstream != "" && v.Downstream != downstream {
			continue
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b controlplane.ToolVariant) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *CatalogStore) PutVariant(_ context.Context, v controlplane.ToolVariant, actor string, expectedVersion int64) (controlplane.ToolVariant, error) {
	if v.Name == "" || v.Upstream == "" || v.Downstream == "" {
		return controlplane.ToolVariant{}, controlplane.ErrToolInvalid
	}
	if v.Spec.ExposedName == "" {
		v.Spec.ExposedName = v.Name
	}
	now := time.Now().UTC()
	s.mu.Lock()
	if _, ok := s.tools[mToolKey(v.Upstream, v.Downstream)]; !ok {
		s.mu.Unlock()
		return controlplane.ToolVariant{}, controlplane.ErrToolNotFound
	}
	cur, ok := s.variants[v.Name]
	if !ok {
		if expectedVersion != 0 {
			s.mu.Unlock()
			return controlplane.ToolVariant{}, controlplane.ErrToolConflict
		}
		v.Version = 1
	} else {
		if expectedVersion != 0 && cur.Version != expectedVersion {
			s.mu.Unlock()
			return controlplane.ToolVariant{}, controlplane.ErrToolConflict
		}
		v.Version = cur.Version + 1
	}
	v.UpdatedBy = actor
	v.UpdatedAt = now
	s.variants[v.Name] = v
	s.rev++
	s.mu.Unlock()
	s.notify()
	return v, nil
}

func (s *CatalogStore) DeleteVariant(_ context.Context, name string, expectedVersion int64) error {
	s.mu.Lock()
	cur, ok := s.variants[name]
	if !ok {
		s.mu.Unlock()
		return controlplane.ErrToolNotFound
	}
	if expectedVersion != 0 && cur.Version != expectedVersion {
		s.mu.Unlock()
		return controlplane.ErrToolConflict
	}
	delete(s.variants, name)
	s.rev++
	s.mu.Unlock()
	s.notify()
	return nil
}

func (s *CatalogStore) ListResources(_ context.Context) ([]controlplane.ResourceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := slices.Collect(maps.Values(s.resources))
	slices.SortFunc(out, func(a, b controlplane.ResourceRecord) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *CatalogStore) GetResource(_ context.Context, name string) (controlplane.ResourceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.resources[name]
	if !ok {
		return controlplane.ResourceRecord{}, controlplane.ErrToolNotFound
	}
	return r, nil
}

func (s *CatalogStore) PutResource(_ context.Context, r controlplane.ResourceRecord, actor string, expectedVersion int64) (controlplane.ResourceRecord, error) {
	if r.Name == "" || r.Upstream == "" {
		return controlplane.ResourceRecord{}, controlplane.ErrToolInvalid
	}
	r.Spec.Name = r.Name
	r.Spec.Upstream = r.Upstream
	now := time.Now().UTC()
	s.mu.Lock()
	cur, ok := s.resources[r.Name]
	if !ok {
		if expectedVersion != 0 {
			s.mu.Unlock()
			return controlplane.ResourceRecord{}, controlplane.ErrToolConflict
		}
		r.Version = 1
	} else {
		if expectedVersion != 0 && cur.Version != expectedVersion {
			s.mu.Unlock()
			return controlplane.ResourceRecord{}, controlplane.ErrToolConflict
		}
		r.Version = cur.Version + 1
	}
	r.UpdatedBy = actor
	r.UpdatedAt = now
	s.resources[r.Name] = r
	s.rev++
	s.mu.Unlock()
	s.notify()
	return r, nil
}

func (s *CatalogStore) DeleteResource(_ context.Context, name string, expectedVersion int64) error {
	s.mu.Lock()
	cur, ok := s.resources[name]
	if !ok {
		s.mu.Unlock()
		return controlplane.ErrToolNotFound
	}
	if expectedVersion != 0 && cur.Version != expectedVersion {
		s.mu.Unlock()
		return controlplane.ErrToolConflict
	}
	delete(s.resources, name)
	s.rev++
	s.mu.Unlock()
	s.notify()
	return nil
}

func (s *CatalogStore) ListPrompts(_ context.Context) ([]controlplane.PromptRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := slices.Collect(maps.Values(s.prompts))
	slices.SortFunc(out, func(a, b controlplane.PromptRecord) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *CatalogStore) GetPrompt(_ context.Context, name string) (controlplane.PromptRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.prompts[name]
	if !ok {
		return controlplane.PromptRecord{}, controlplane.ErrToolNotFound
	}
	return p, nil
}

func (s *CatalogStore) PutPrompt(_ context.Context, p controlplane.PromptRecord, actor string, expectedVersion int64) (controlplane.PromptRecord, error) {
	if p.Name == "" || p.Upstream == "" {
		return controlplane.PromptRecord{}, controlplane.ErrToolInvalid
	}
	p.Spec.Name = p.Name
	p.Spec.Upstream = p.Upstream
	now := time.Now().UTC()
	s.mu.Lock()
	cur, ok := s.prompts[p.Name]
	if !ok {
		if expectedVersion != 0 {
			s.mu.Unlock()
			return controlplane.PromptRecord{}, controlplane.ErrToolConflict
		}
		p.Version = 1
	} else {
		if expectedVersion != 0 && cur.Version != expectedVersion {
			s.mu.Unlock()
			return controlplane.PromptRecord{}, controlplane.ErrToolConflict
		}
		p.Version = cur.Version + 1
	}
	p.UpdatedBy = actor
	p.UpdatedAt = now
	s.prompts[p.Name] = p
	s.rev++
	s.mu.Unlock()
	s.notify()
	return p, nil
}

func (s *CatalogStore) DeletePrompt(_ context.Context, name string, expectedVersion int64) error {
	s.mu.Lock()
	cur, ok := s.prompts[name]
	if !ok {
		s.mu.Unlock()
		return controlplane.ErrToolNotFound
	}
	if expectedVersion != 0 && cur.Version != expectedVersion {
		s.mu.Unlock()
		return controlplane.ErrToolConflict
	}
	delete(s.prompts, name)
	s.rev++
	s.mu.Unlock()
	s.notify()
	return nil
}

func (s *CatalogStore) Revision(_ context.Context) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return strconv.FormatInt(s.rev, 10), nil
}

func (s *CatalogStore) GetMeta(_ context.Context, key string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.meta[key]
	return v, ok, nil
}

func (s *CatalogStore) SetMetaOnce(_ context.Context, key, value string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.meta[key]; ok {
		return false, nil
	}
	s.meta[key] = value
	return true, nil
}
