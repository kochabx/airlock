package dlp

type SourceKind string

const (
	SourceKnownFormat SourceKind = "known_format"
	SourceStructural  SourceKind = "structural"
	SourceKeyDefinite SourceKind = "key_definite"
	SourceKeyEntropy  SourceKind = "key_entropy"
	SourceCustomRule  SourceKind = "custom_rule"
)

type Finding struct {
	Start, End                     int
	Path, RuleID, InfoType, Entity string
	Confidence                     float64
	Source                         SourceKind
	quoteJSON                      bool
}

type SafeFinding struct {
	Start      int        `json:"start"`
	End        int        `json:"end"`
	Path       string     `json:"path,omitempty"`
	RuleID     string     `json:"ruleId"`
	InfoType   string     `json:"infoType"`
	Confidence float64    `json:"confidence"`
	Action     ActionKind `json:"action"`
}

type Report struct {
	Findings   []SafeFinding  `json:"findings,omitempty"`
	Redactions int            `json:"redactions"`
	Audited    int            `json:"audited"`
	Withheld   bool           `json:"withheld"`
	RuleCounts map[string]int `json:"ruleCounts,omitempty"`
}

func (r *Report) Add(other Report) {
	r.Findings = append(r.Findings, other.Findings...)
	r.Redactions += other.Redactions
	r.Audited += other.Audited
	r.Withheld = r.Withheld || other.Withheld
	for id, count := range other.RuleCounts {
		if r.RuleCounts == nil {
			r.RuleCounts = make(map[string]int)
		}
		r.RuleCounts[id] += count
	}
}
