package memstore

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// CapabilityStore is an in-memory CapabilityStore for development mode and tests.
type CapabilityStore struct {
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

var _ controlplane.CapabilityStore = (*CapabilityStore)(nil)

func NewCapabilityStore() *CapabilityStore {
	return &CapabilityStore{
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

func (s *CapabilityStore) SetOnChange(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = fn
}

func (s *CapabilityStore) notify() {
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

func (s *CapabilityStore) ListTools(_ context.Context, upstream string, state controlplane.ToolState) ([]controlplane.ToolRecord, error) {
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

func (s *CapabilityStore) GetTool(_ context.Context, upstream, downstream string) (controlplane.ToolRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tools[mToolKey(upstream, downstream)]
	if !ok {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	return t, nil
}

func (s *CapabilityStore) UpsertToolSpec(_ context.Context, upstream, downstream, exposedName string, spec controlplane.ToolSpec, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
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

func (s *CapabilityStore) ApproveTool(_ context.Context, upstream, downstream, expectedSHA256 string, spec *controlplane.ToolSpec, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	k := mToolKey(upstream, downstream)
	cur, ok := s.tools[k]
	if !ok {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if expectedVersion != 0 && cur.Version != expectedVersion {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	targetSHA := cur.PendingSHA256
	targetDesc := cur.PendingDescriptor
	if targetSHA == "" {
		targetSHA = cur.ApprovedSHA256
		targetDesc = cur.ApprovedDescriptor
	}
	if targetSHA == "" {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	if expectedSHA256 != "" && expectedSHA256 != targetSHA {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	if spec != nil {
		cur.Spec = *spec
	}
	if cur.Spec.ExposedName != "" {
		cur.ExposedName = cur.Spec.ExposedName
	} else {
		cur.Spec.ExposedName = cur.ExposedName
	}
	for otherK, other := range s.tools {
		if otherK != k && other.ExposedName == cur.ExposedName {
			s.mu.Unlock()
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
	}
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
	s.rev++
	s.mu.Unlock()
	s.notify()
	return cur, nil
}

func (s *CapabilityStore) SetToolState(_ context.Context, upstream, downstream string, state controlplane.ToolState, actor string, expectedVersion int64) (controlplane.ToolRecord, error) {
	if !controlplane.ValidToolState(state) {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	now := time.Now().UTC()
	s.mu.Lock()
	k := mToolKey(upstream, downstream)
	cur, ok := s.tools[k]
	if !ok {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if expectedVersion != 0 && cur.Version != expectedVersion {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	if state == controlplane.ToolActive && cur.ApprovedSHA256 == "" {
		s.mu.Unlock()
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	cur.State = state
	cur.Version++
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	s.tools[k] = cur
	s.rev++
	s.mu.Unlock()
	s.notify()
	return cur, nil
}

func (s *CapabilityStore) DeleteTool(_ context.Context, upstream, downstream string) error {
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

func (s *CapabilityStore) BeginScan(_ context.Context, upstream string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq[upstream]++
	return s.seq[upstream], nil
}

func (s *CapabilityStore) CommitScan(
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
				State:          cur.State,
				ApprovedSHA256: cur.ApprovedSHA256,
				PendingSHA256:  cur.PendingSHA256,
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
		switch outcome.Action {
		case controlplane.ToolScanInsertActive:
			exposed := upstream + "." + d.Name
			s.tools[k] = controlplane.ToolRecord{
				Upstream:           upstream,
				Downstream:         d.Name,
				ExposedName:        exposed,
				State:              controlplane.ToolActive,
				ApprovedSHA256:     sha,
				ApprovedDescriptor: d,
				InjectionSignals:   sigs,
				ApprovedBy:         "development-mode",
				ApprovedAt:         now,
				DiscoveredAt:       now,
				Spec:               controlplane.ToolSpec{ExposedName: exposed, Access: string(broker.AccessRead)},
				Version:            1,
				UpdatedBy:          "development-mode",
				UpdatedAt:          now,
			}
		case controlplane.ToolScanInsertDiscovered:
			exposed := upstream + "." + d.Name
			s.tools[k] = controlplane.ToolRecord{
				Upstream:          upstream,
				Downstream:        d.Name,
				ExposedName:       exposed,
				State:             controlplane.ToolDiscovered,
				PendingSHA256:     sha,
				PendingDescriptor: d,
				InjectionSignals:  sigs,
				DiscoveredAt:      now,
				Spec:              controlplane.ToolSpec{ExposedName: exposed},
				Version:           1,
				UpdatedAt:         now,
			}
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

func (s *CapabilityStore) ListVariants(_ context.Context, upstream, downstream string) ([]controlplane.ToolVariant, error) {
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

func (s *CapabilityStore) PutVariant(_ context.Context, v controlplane.ToolVariant, actor string, expectedVersion int64) (controlplane.ToolVariant, error) {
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

func (s *CapabilityStore) DeleteVariant(_ context.Context, name string, expectedVersion int64) error {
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

func (s *CapabilityStore) ListResources(_ context.Context) ([]controlplane.ResourceRecord, error) {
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

func (s *CapabilityStore) GetResource(_ context.Context, name string) (controlplane.ResourceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.resources[name]
	if !ok {
		return controlplane.ResourceRecord{}, controlplane.ErrToolNotFound
	}
	return r, nil
}

func (s *CapabilityStore) PutResource(_ context.Context, r controlplane.ResourceRecord, actor string, expectedVersion int64) (controlplane.ResourceRecord, error) {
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

func (s *CapabilityStore) DeleteResource(_ context.Context, name string, expectedVersion int64) error {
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

func (s *CapabilityStore) ListPrompts(_ context.Context) ([]controlplane.PromptRecord, error) {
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

func (s *CapabilityStore) GetPrompt(_ context.Context, name string) (controlplane.PromptRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.prompts[name]
	if !ok {
		return controlplane.PromptRecord{}, controlplane.ErrToolNotFound
	}
	return p, nil
}

func (s *CapabilityStore) PutPrompt(_ context.Context, p controlplane.PromptRecord, actor string, expectedVersion int64) (controlplane.PromptRecord, error) {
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

func (s *CapabilityStore) DeletePrompt(_ context.Context, name string, expectedVersion int64) error {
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

func (s *CapabilityStore) Revision(_ context.Context) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return strconv.FormatInt(s.rev, 10), nil
}

func (s *CapabilityStore) GetMeta(_ context.Context, key string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.meta[key]
	return v, ok, nil
}

func (s *CapabilityStore) SetMetaOnce(_ context.Context, key, value string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.meta[key]; ok {
		return false, nil
	}
	s.meta[key] = value
	return true, nil
}
