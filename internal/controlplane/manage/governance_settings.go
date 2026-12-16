package manage

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
)

// GovernanceService manages dynamic governance settings, assets, notifications,
// LLM routes, A2A agents, composites, and custom OPA policies.
type GovernanceService struct {
	Store        brokercp.GovernanceStore
	NotifySealer broker.Sealer
	BootCfg      controlplane.Config
	StaticCfg    func() controlplane.Config
	LiveCfg      func() *controlplane.Config
	ScrubLine    func(string) string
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

// GetEgress returns the active egress configuration.
func (s *GovernanceService) GetEgress(ctx context.Context) (controlplane.Egress, error) {
	if s.Store != nil {
		if st, err := s.Store.GetSetting(ctx, brokercp.SettingEgress); err == nil {
			var eg controlplane.Egress
			if err := json.Unmarshal(st.Value, &eg); err == nil {
				return eg, nil
			}
		}
	}
	return s.liveConfig().Egress, nil
}

// UpdateEgress validates and persists egress DLP configuration.
func (s *GovernanceService) UpdateEgress(ctx context.Context, eg controlplane.Egress, actor string) (controlplane.Egress, error) {
	if err := s.ensureStore(); err != nil {
		return controlplane.Egress{}, err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceSettings, brokercp.SettingEgress)
	if err != nil {
		return controlplane.Egress{}, err
	}
	var custom []egress.CustomRule
	for _, r := range eg.CustomRules {
		custom = append(custom, egress.CustomRule{
			Name:    r.Name,
			Pattern: r.Pattern,
			Profile: r.Profile,
			Replace: r.Replace,
		})
	}
	if _, err := egress.NewTuning(custom, eg.AllowKeys); err != nil {
		return controlplane.Egress{}, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	raw, err := json.Marshal(eg)
	if err != nil {
		return controlplane.Egress{}, err
	}
	if _, err := s.Store.PutSetting(ctx, brokercp.SettingEgress, raw, actor, version); err != nil {
		return controlplane.Egress{}, err
	}
	s.sync()
	return eg, nil
}

// PreviewEgress scrubs text using the live egress configuration.
func (s *GovernanceService) PreviewEgress(_ context.Context, text string) brokercp.EgressPreviewResult {
	scrubbed := text
	if s.ScrubLine != nil {
		scrubbed = s.ScrubLine(text)
	}
	return brokercp.EgressPreviewResult{Scrubbed: scrubbed, Changed: scrubbed != text}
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
	if lim.PerPrincipal < 0 || lim.PerTenant < 0 || lim.Global < 0 || lim.MaxCallsPerSession < 0 || lim.RepeatFailureLimit < 0 {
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
