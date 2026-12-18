package manage

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/dlp"
	"net/http"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// GovernanceService manages dynamic governance settings, assets, notifications,
// LLM routes, A2A agents, composites, and custom OPA policies.
type GovernanceService struct {
	Store        brokercp.GovernanceStore
	NotifySealer broker.Sealer
	BootCfg      controlplane.Config
	StaticCfg    func() controlplane.Config
	LiveCfg      func() *controlplane.Config
	LarkNotifier func() approval.Notifier
	NotifyClient *http.Client
	RequestSync  func(reason string, kinds ...brokercp.PendingKind)
}

func (s *GovernanceService) ensureStore() error {
	if s.Store == nil {
		return brokercp.ErrGovernanceDisabled
	}
	return nil
}

func (s *GovernanceService) sync() {
	if s.RequestSync != nil {
		s.RequestSync("governance", brokercp.PendingGovernance)
	}
}

func (s *GovernanceService) liveConfig() controlplane.Config {
	if s.LiveCfg != nil {
		if cfg := s.LiveCfg(); cfg != nil {
			return *cfg
		}
	}
	return s.BootCfg
}

func (s *GovernanceService) staticConfig() controlplane.Config {
	if s.StaticCfg != nil {
		return s.StaticCfg()
	}
	return s.BootCfg
}

// ListAssets returns all dynamic asset records.
func (s *GovernanceService) ListAssets(ctx context.Context) ([]brokercp.AssetRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListAssets(ctx)
}

// PutAsset creates or updates a dynamic asset record.
func (s *GovernanceService) PutAsset(ctx context.Context, rec brokercp.AssetRecord, actor string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	if rec.Name == "" || rec.Environment == "" {
		return fmt.Errorf("%w: asset name and environment are required", brokercp.ErrGovernanceInvalid)
	}
	version := rec.Version
	if version == 0 {
		var err error
		version, err = s.Store.Version(ctx, brokercp.ResourceAssets, rec.Name)
		if err != nil {
			return err
		}
	}
	if err := s.Store.PutAsset(ctx, rec, actor, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// DeleteAsset removes a dynamic asset record.
func (s *GovernanceService) DeleteAsset(ctx context.Context, name, _ string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceAssets, name)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteAsset(ctx, name, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// GetEgress reads the saved configuration and its update precondition.
func (s *GovernanceService) GetEgress(ctx context.Context) (brokercp.EgressSettings, error) {
	if s.Store != nil {
		setting, err := s.Store.GetSetting(ctx, brokercp.SettingEgress)
		if err == nil {
			return brokercp.EgressSettings{Config: setting.Value, Version: &setting.Version}, nil
		}
		if !errors.Is(err, brokercp.ErrGovernanceNotFound) {
			return brokercp.EgressSettings{}, err
		}
	}
	version := int64(0)
	raw, err := json.Marshal(s.staticConfig().Egress)
	return brokercp.EgressSettings{Config: raw, Version: &version}, err
}

// UpdateEgress validates the draft and writes it only at the version read by the editor.
func (s *GovernanceService) UpdateEgress(ctx context.Context, eg controlplane.Egress, actor string, expected int64) (brokercp.EgressSettings, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.EgressSettings{}, err
	}
	engine, err := eg.Compile()
	if err != nil {
		return brokercp.EgressSettings{}, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	if llm := s.liveConfig().LLM; llm != nil && !engine.HasProfile(llm.DefaultRedactProfile) {
		return brokercp.EgressSettings{}, fmt.Errorf("%w: LLM default profile is missing from egress configuration", brokercp.ErrGovernanceInvalid)
	}
	raw, err := json.Marshal(eg)
	if err != nil {
		return brokercp.EgressSettings{}, err
	}
	st, err := s.Store.PutSetting(ctx, brokercp.SettingEgress, raw, actor, expected)
	if err != nil {
		return brokercp.EgressSettings{}, err
	}
	s.sync()
	return brokercp.EgressSettings{Config: st.Value, Version: &st.Version}, nil
}

// PreviewEgress evaluates the draft or the active configuration without persisting it.
func (s *GovernanceService) PreviewEgress(_ context.Context, req brokercp.EgressPreviewRequest) (brokercp.EgressPreviewResult, error) {
	eg := s.liveConfig().Egress
	if len(req.Draft) > 0 {
		eg = controlplane.Egress{}
		if err := json.Unmarshal(req.Draft, &eg, json.RejectUnknownMembers(true)); err != nil || req.Draft.Kind() != '{' {
			return brokercp.EgressPreviewResult{}, fmt.Errorf("%w: invalid egress draft", brokercp.ErrGovernanceInvalid)
		}
	}
	engine, err := eg.Compile()
	if err != nil {
		return brokercp.EgressPreviewResult{}, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	if !engine.HasProfile(req.Profile) {
		return brokercp.EgressPreviewResult{}, fmt.Errorf("%w: unknown DLP profile", brokercp.ErrGovernanceInvalid)
	}
	opts := dlp.Options{Profile: req.Profile, SourceSpans: true}
	if engine.NeedsPseudonyms(opts) {
		salt := make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return brokercp.EgressPreviewResult{}, fmt.Errorf("preview pseudonymization unavailable")
		}
		opts.Pseudonymize = dlp.NewPseudonymizer(salt)
	}
	scrubbed, report := engine.ScanDocument(req.Text, opts)
	return brokercp.EgressPreviewResult{Scrubbed: scrubbed, Changed: scrubbed != req.Text, Report: report}, nil
}

// GetEnvironment returns the active environment name.
func (s *GovernanceService) GetEnvironment(ctx context.Context) (string, error) {
	if s.Store != nil {
		if st, err := s.Store.GetSetting(ctx, brokercp.SettingEnvironment); err == nil {
			var env string
			if err := json.Unmarshal(st.Value, &env); err == nil && env != "" {
				return env, nil
			}
		}
	}
	return s.BootCfg.Environment, nil
}

// UpdateEnvironment persists the active environment name.
func (s *GovernanceService) UpdateEnvironment(ctx context.Context, env, actor string) (string, error) {
	if err := s.ensureStore(); err != nil {
		return "", err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceSettings, brokercp.SettingEnvironment)
	if err != nil {
		return "", err
	}
	if env == "" {
		return "", fmt.Errorf("%w: environment cannot be empty", brokercp.ErrGovernanceInvalid)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	if _, err := s.Store.PutSetting(ctx, brokercp.SettingEnvironment, raw, actor, version); err != nil {
		return "", err
	}
	s.sync()
	return env, nil
}

// GetLimits returns the active rate/call limits.
func (s *GovernanceService) GetLimits(ctx context.Context) (controlplane.Limits, error) {
	if s.Store != nil {
		if st, err := s.Store.GetSetting(ctx, brokercp.SettingLimits); err == nil {
			var lim controlplane.Limits
			if err := json.Unmarshal(st.Value, &lim); err == nil {
				return lim, nil
			}
		}
	}
	return s.liveConfig().Limits, nil
}

// UpdateLimits validates and persists rate/call limits.
func (s *GovernanceService) UpdateLimits(ctx context.Context, lim controlplane.Limits, actor string) (controlplane.Limits, error) {
	if err := s.ensureStore(); err != nil {
		return controlplane.Limits{}, err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceSettings, brokercp.SettingLimits)
	if err != nil {
		return controlplane.Limits{}, err
	}
	if lim.PerPrincipal < 0 || lim.Global < 0 || lim.MaxCallsPerSession < 0 || lim.RepeatFailureLimit < 0 {
		return controlplane.Limits{}, fmt.Errorf("%w: limits cannot be negative", brokercp.ErrGovernanceInvalid)
	}
	raw, err := json.Marshal(lim)
	if err != nil {
		return controlplane.Limits{}, err
	}
	if _, err := s.Store.PutSetting(ctx, brokercp.SettingLimits, raw, actor, version); err != nil {
		return controlplane.Limits{}, err
	}
	s.sync()
	return lim, nil
}
