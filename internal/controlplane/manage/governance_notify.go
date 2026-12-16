package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// NotifyDTO is the API representation of an approval notification channel.
type NotifyDTO struct {
	ID        string   `json:"id,omitempty"`
	Type      string   `json:"type"`
	URLEnv    string   `json:"urlEnv,omitempty"`
	URL       string   `json:"url,omitempty"`
	HasURL    bool     `json:"hasUrl,omitempty"`
	SecretEnv string   `json:"secretEnv,omitempty"`
	Secret    string   `json:"secret,omitempty"`
	HasSecret bool     `json:"hasSecret,omitempty"`
	ChatID    string   `json:"chatId,omitempty"`
	Events    []string `json:"events,omitempty"`
}

type storedNotifyDTO struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	URLEnv       string   `json:"urlEnv,omitempty"`
	URLSealed    string   `json:"urlSealed,omitempty"`
	SecretEnv    string   `json:"secretEnv,omitempty"`
	SecretSealed string   `json:"secretSealed,omitempty"`
	ChatID       string   `json:"chatId,omitempty"`
	Events       []string `json:"events,omitempty"`
}

func (s *GovernanceService) loadStoredNotify(ctx context.Context) ([]storedNotifyDTO, bool) {
	if s.Store == nil {
		return nil, false
	}
	items, version, err := s.readStoredNotify(ctx)
	return items, err == nil && version > 0
}

func (s *GovernanceService) readStoredNotify(ctx context.Context) ([]storedNotifyDTO, int64, error) {
	st, err := s.Store.GetSetting(ctx, brokercp.SettingNotify)
	if errors.Is(err, brokercp.ErrGovernanceNotFound) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var items []storedNotifyDTO
	if err := json.Unmarshal(st.Value, &items); err != nil {
		return nil, 0, fmt.Errorf("decode stored notifications: %w", err)
	}
	return items, st.Version, nil
}

func (s *GovernanceService) openNotifySecret(aadPrefix, id, envName, sealed string) (string, error) {
	if envName != "" {
		return controlplane.SecretFromEnv(envName).Reveal()
	}
	if sealed == "" {
		return "", nil
	}
	if s.NotifySealer == nil {
		return "", fmt.Errorf("gateway secretKey is required to decrypt stored notify credential")
	}
	plain, err := s.NotifySealer.Open(aadPrefix+id, sealed)
	if err != nil {
		return "", fmt.Errorf("decrypt notify credential: %w", err)
	}
	return string(plain), nil
}

func (s *GovernanceService) buildNotifiersFromStored(items []storedNotifyDTO) ([]approval.Notifier, error) {
	var notifiers []approval.Notifier
	for _, item := range items {
		if item.Type == "telegram" {
			if item.SecretEnv == "" && item.SecretSealed == "" {
				return nil, fmt.Errorf("telegram requires bot token")
			}
			if strings.TrimSpace(item.ChatID) == "" {
				return nil, fmt.Errorf("telegram requires chatId")
			}
			secret, err := s.openNotifySecret("notify:secret:", item.ID, item.SecretEnv, item.SecretSealed)
			if err != nil {
				return nil, err
			}
			u, err := s.openNotifySecret("notify:url:", item.ID, item.URLEnv, item.URLSealed)
			if err != nil {
				return nil, err
			}
			notifiers = append(notifiers, approval.Webhook{
				Kind:   "telegram",
				URL:    u,
				Secret: secret,
				ChatID: strings.TrimSpace(item.ChatID),
				Events: item.Events,
				Client: s.NotifyClient,
			})
			continue
		}
		if item.URLEnv == "" && item.URLSealed == "" {
			return nil, fmt.Errorf("%s requires webhook URL", item.Type)
		}
		u, err := s.openNotifySecret("notify:url:", item.ID, item.URLEnv, item.URLSealed)
		if err != nil {
			return nil, err
		}
		secret, err := s.openNotifySecret("notify:secret:", item.ID, item.SecretEnv, item.SecretSealed)
		if err != nil {
			return nil, err
		}
		if secret != "" && (item.Type == "slack" || item.Type == "wecom") {
			return nil, fmt.Errorf("%s does not support signing secret", item.Type)
		}
		notifiers = append(notifiers, approval.Webhook{
			Kind:   item.Type,
			URL:    u,
			Events: item.Events,
			Secret: secret,
			Client: s.NotifyClient,
		})
	}
	return notifiers, nil
}

// BuildNotifiers constructs approval.Notifiers from static config entries.
func (s *GovernanceService) BuildNotifiers(targets []controlplane.Notify) ([]approval.Notifier, error) {
	var notifiers []approval.Notifier
	for _, n := range targets {
		if n.Type == "telegram" {
			if n.Secret.IsZero() {
				return nil, fmt.Errorf("telegram requires bot token secretEnv")
			}
			if strings.TrimSpace(n.ChatID) == "" {
				return nil, fmt.Errorf("telegram requires chatId")
			}
			secret, err := n.Secret.Reveal()
			if err != nil {
				return nil, err
			}
			u := ""
			if !n.URL.IsZero() {
				if u, err = n.URL.Reveal(); err != nil {
					return nil, err
				}
			}
			notifiers = append(notifiers, approval.Webhook{
				Kind:   "telegram",
				URL:    u,
				Secret: secret,
				ChatID: strings.TrimSpace(n.ChatID),
				Events: n.Events,
				Client: s.NotifyClient,
			})
			continue
		}
		if n.URL.IsZero() {
			return nil, fmt.Errorf("%s requires urlEnv", n.Type)
		}
		u, err := n.URL.Reveal()
		if err != nil {
			return nil, err
		}
		secret := ""
		if !n.Secret.IsZero() {
			if n.Type == "slack" || n.Type == "wecom" {
				return nil, fmt.Errorf("%s does not support signing secret", n.Type)
			}
			if secret, err = n.Secret.Reveal(); err != nil {
				return nil, err
			}
		}
		notifiers = append(notifiers, approval.Webhook{
			Kind:   n.Type,
			URL:    u,
			Events: n.Events,
			Secret: secret,
			Client: s.NotifyClient,
		})
	}
	return notifiers, nil
}

// PrepareNotifiers resolves active notifiers from DB or static config, plus Lark.
func (s *GovernanceService) PrepareNotifiers(ctx context.Context) ([]approval.Notifier, error) {
	var (
		notifiers []approval.Notifier
		err       error
		items     []storedNotifyDTO
		version   int64
	)
	if s.Store != nil {
		items, version, err = s.readStoredNotify(ctx)
		if err != nil {
			return nil, err
		}
	}
	if version > 0 {
		notifiers, err = s.buildNotifiersFromStored(items)
	} else {
		notifiers, err = s.BuildNotifiers(s.BootCfg.Approval.Notify)
	}
	if err != nil {
		return nil, err
	}
	if s.LarkNotifier != nil {
		if lark := s.LarkNotifier(); lark != nil {
			notifiers = append(notifiers, lark)
		}
	}
	return notifiers, nil
}

// GetNotifyDTOs returns notification channels with secrets redacted.
func (s *GovernanceService) GetNotifyDTOs(ctx context.Context) ([]NotifyDTO, error) {
	if items, ok := s.loadStoredNotify(ctx); ok {
		out := make([]NotifyDTO, len(items))
		for i, item := range items {
			out[i] = NotifyDTO{
				ID:        item.ID,
				Type:      item.Type,
				URLEnv:    item.URLEnv,
				HasURL:    item.URLSealed != "",
				SecretEnv: item.SecretEnv,
				HasSecret: item.SecretSealed != "",
				ChatID:    item.ChatID,
				Events:    item.Events,
			}
		}
		return out, nil
	}
	out := make([]NotifyDTO, len(s.BootCfg.Approval.Notify))
	for i, n := range s.BootCfg.Approval.Notify {
		out[i] = NotifyDTO{
			Type:      n.Type,
			URLEnv:    n.URL.Env(),
			SecretEnv: n.Secret.Env(),
			ChatID:    n.ChatID,
			Events:    n.Events,
		}
	}
	return out, nil
}

func (s *GovernanceService) sealNotifyValue(aadPrefix, id, plain, envName string, keepExisting bool, prevSealed string) (string, string, error) {
	if envName = strings.TrimSpace(envName); envName != "" {
		return envName, "", nil
	}
	if plain = strings.TrimSpace(plain); plain != "" {
		if s.NotifySealer == nil {
			return "", "", fmt.Errorf("%w: gateway secretKey is required for encrypted notify credentials", brokercp.ErrGovernanceInvalid)
		}
		sealed, err := s.NotifySealer.Seal(aadPrefix+id, []byte(plain))
		if err != nil {
			return "", "", err
		}
		return "", sealed, nil
	}
	if keepExisting && prevSealed != "" {
		return "", prevSealed, nil
	}
	return "", "", nil
}

// UpdateNotifyDTOs validates, seals, and persists notification channel configs.
func (s *GovernanceService) UpdateNotifyDTOs(ctx context.Context, dtos []NotifyDTO, actor string) ([]NotifyDTO, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	prevByID := map[string]storedNotifyDTO{}
	prev, version, err := s.readStoredNotify(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range prev {
		prevByID[item.ID] = item
	}
	stored := make([]storedNotifyDTO, len(dtos))
	for i, d := range dtos {
		switch d.Type {
		case "webhook", "feishu", "lark", "dingtalk", "wecom", "slack", "telegram":
		default:
			return nil, fmt.Errorf("%w: unsupported notify type %q", brokercp.ErrGovernanceInvalid, d.Type)
		}
		if plainURL := strings.TrimSpace(d.URL); plainURL != "" {
			if u, err := parseNotifyURL(plainURL); err != nil {
				return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
			} else {
				_ = u
			}
		}
		id := strings.TrimSpace(d.ID)
		if id == "" {
			id = uuid.NewV7().String()
		}
		prev := prevByID[id]
		urlEnv, urlSealed, err := s.sealNotifyValue("notify:url:", id, d.URL, d.URLEnv, d.HasURL, prev.URLSealed)
		if err != nil {
			return nil, err
		}
		secEnv, secSealed, err := s.sealNotifyValue("notify:secret:", id, d.Secret, d.SecretEnv, d.HasSecret, prev.SecretSealed)
		if err != nil {
			return nil, err
		}
		stored[i] = storedNotifyDTO{
			ID:           id,
			Type:         d.Type,
			URLEnv:       urlEnv,
			URLSealed:    urlSealed,
			SecretEnv:    secEnv,
			SecretSealed: secSealed,
			ChatID:       strings.TrimSpace(d.ChatID),
			Events:       d.Events,
		}
	}
	if _, err := s.buildNotifiersFromStored(stored); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if _, err := s.Store.PutSetting(ctx, brokercp.SettingNotify, raw, actor, version); err != nil {
		return nil, err
	}
	s.sync()
	out := make([]NotifyDTO, len(stored))
	for i, item := range stored {
		out[i] = NotifyDTO{
			ID:        item.ID,
			Type:      item.Type,
			URLEnv:    item.URLEnv,
			HasURL:    item.URLSealed != "",
			SecretEnv: item.SecretEnv,
			HasSecret: item.SecretSealed != "",
			ChatID:    item.ChatID,
			Events:    item.Events,
		}
	}
	return out, nil
}

// TestNotify sends a test notification across all configured channels.
func (s *GovernanceService) TestNotify(ctx context.Context, msg string) brokercp.NotifyTestResult {
	targets, err := s.PrepareNotifiers(ctx)
	if err != nil {
		return brokercp.NotifyTestResult{Errors: []string{err.Error()}}
	}
	if msg == "" {
		msg = "Airlock test notification"
	}
	notice := approval.Notice{
		Event:   "test",
		Tool:    "airlock/test",
		Impact:  msg,
		Owner:   broker.AgentConsole,
		Expires: time.Now().UTC().Add(5 * time.Minute),
	}
	res := brokercp.NotifyTestResult{}
	for _, t := range targets {
		if err := t.Notify(ctx, notice); err != nil {
			res.Errors = append(res.Errors, err.Error())
		} else {
			res.Sent++
		}
	}
	return res
}
