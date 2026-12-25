package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

type NotifyDTO = brokercp.NotifyDTO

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

func buildWebhookNotifier(kind, chatID, u, secret string, events []string, client *http.Client) (approval.Notifier, error) {
	if kind == "telegram" {
		if secret == "" {
			return nil, fmt.Errorf("telegram requires bot token")
		}
		if strings.TrimSpace(chatID) == "" {
			return nil, fmt.Errorf("telegram requires chatId")
		}
		return approval.Webhook{
			Kind:   "telegram",
			URL:    u,
			Secret: secret,
			ChatID: strings.TrimSpace(chatID),
			Events: events,
			Client: client,
		}, nil
	}
	if u == "" {
		return nil, fmt.Errorf("%s requires webhook URL", kind)
	}
	if secret != "" && (kind == "slack" || kind == "wecom") {
		return nil, fmt.Errorf("%s does not support signing secret", kind)
	}
	return approval.Webhook{
		Kind:   kind,
		URL:    u,
		Events: events,
		Secret: secret,
		Client: client,
	}, nil
}

func (s *GovernanceService) buildNotifiersFromStored(items []storedNotifyDTO) ([]approval.Notifier, error) {
	notifiers := make([]approval.Notifier, 0, len(items))
	for _, item := range items {
		if item.Type == "telegram" && item.SecretEnv == "" && item.SecretSealed == "" {
			return nil, fmt.Errorf("telegram requires bot token")
		}
		if item.Type != "telegram" && item.URLEnv == "" && item.URLSealed == "" {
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
		n, err := buildWebhookNotifier(item.Type, item.ChatID, u, secret, item.Events, s.NotifyClient)
		if err != nil {
			return nil, err
		}
		notifiers = append(notifiers, n)
	}
	return notifiers, nil
}

// BuildNotifiers constructs approval.Notifiers from static config entries.
func (s *GovernanceService) BuildNotifiers(targets []controlplane.Notify) ([]approval.Notifier, error) {
	notifiers := make([]approval.Notifier, 0, len(targets))
	for _, target := range targets {
		if target.Type == "telegram" && target.Secret.IsZero() {
			return nil, fmt.Errorf("telegram requires bot token secretEnv")
		}
		if target.Type != "telegram" && target.URL.IsZero() {
			return nil, fmt.Errorf("%s requires urlEnv", target.Type)
		}
		var u, secret string
		var err error
		if !target.URL.IsZero() {
			if u, err = target.URL.Reveal(); err != nil {
				return nil, err
			}
		}
		if !target.Secret.IsZero() {
			if secret, err = target.Secret.Reveal(); err != nil {
				return nil, err
			}
		}
		n, err := buildWebhookNotifier(target.Type, target.ChatID, u, secret, target.Events, s.NotifyClient)
		if err != nil {
			return nil, err
		}
		notifiers = append(notifiers, n)
	}
	return notifiers, nil
}

// PrepareNotifiers resolves active notifiers from DB or static config, plus Lark.
func (s *GovernanceService) PrepareNotifiers(ctx context.Context) ([]approval.Notifier, error) {
	return s.PrepareNotifiersFor(ctx, s.liveConfig().Approval.Notify)
}

func (s *GovernanceService) PrepareNotifiersFor(ctx context.Context, base []controlplane.Notify) ([]approval.Notifier, error) {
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
		notifiers, err = s.BuildNotifiers(base)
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
	base := s.liveConfig().Approval.Notify
	out := make([]NotifyDTO, len(base))
	for i, n := range base {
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

func (s *GovernanceService) sealNotifyValue(aadPrefix, id, plain, envName string, keepExisting bool,
	prevSealed string) (string, string, error) {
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
			if _, err := parseNotifyURL(plainURL); err != nil {
				return nil, fmt.Errorf("%w: %w", brokercp.ErrGovernanceInvalid, err)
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
		return nil, fmt.Errorf("%w: %w", brokercp.ErrGovernanceInvalid, err)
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
