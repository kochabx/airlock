package dlp

type Config struct {
	DefaultProfile string             `json:"defaultProfile,omitempty"`
	MaxDecodeDepth int                `json:"maxDecodeDepth,omitempty"`
	Entropy        EntropyConfig      `json:"entropy,omitempty"`
	DisabledRules  []string           `json:"disabledRules,omitempty"`
	Allowlist      Allowlist          `json:"allowlist,omitempty"`
	CustomRules    []CustomRule       `json:"customRules,omitempty"`
	Profiles       map[string]Profile `json:"profiles,omitempty"`
}

type Allowlist struct {
	Keys      []string `json:"keys,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	Patterns  []string `json:"patterns,omitempty"`
	Stopwords []string `json:"stopwords,omitempty"`
}

type EntropyConfig struct {
	MinLength        int     `json:"minLength,omitempty"`
	MinEffectiveBits float64 `json:"minEffectiveBits,omitempty"`
	HexThreshold     float64 `json:"hexThreshold,omitempty"`
	Base64Threshold  float64 `json:"base64Threshold,omitempty"`
}

type CustomRule struct {
	ID         string    `json:"id"`
	InfoType   string    `json:"infoType"`
	Pattern    string    `json:"pattern"`
	Keywords   []string  `json:"keywords,omitempty"`
	Confidence float64   `json:"confidence"`
	Allowlist  Allowlist `json:"allowlist,omitempty"`
}

type Options struct {
	SourceSpans  bool
	Normalize    func(string) string
	Profile      string
	Fields       []string
	Pseudonymize func(entity, value string) string
}
