package detect

import "regexp"

// PolicyDTO is the JSON-friendly wire/storage form of Policy — slices and
// maps-of-slices instead of sets, since nothing outside this package
// benefits from set semantics and a UI form needs something it can
// round-trip through plain JSON. The control plane stores this verbatim;
// the web console edits it directly.
type PolicyDTO struct {
	AllowedTools     []string            `json:"allowed_tools"`
	AllowedDomains   []string            `json:"allowed_domains"`
	TokenBudget      int                 `json:"token_budget"`
	LoopThreshold    int                 `json:"loop_threshold"`
	MaxFanout        int                 `json:"max_fanout"`
	RoleGrants       map[string][]string `json:"role_grants"`
	FailClosedTypes  []string            `json:"fail_closed_types"`
	StripInjection   bool                `json:"strip_injection"`
	QuarantinedTools []string            `json:"quarantined_tools"`
	ArgPatterns      []ArgPatternDTO     `json:"arg_patterns,omitempty"`
	ShellTools       []string            `json:"shell_tools,omitempty"`
}

// ArgPatternDTO is the JSON-serializable form of ArgPattern. Pattern is the
// raw regex string; it is compiled when converting to Policy via ToPolicy.
// Invalid patterns are silently skipped, matching the env-var loader behavior.
type ArgPatternDTO struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Pattern  string `json:"pattern"`
}

func (p Policy) ToDTO() PolicyDTO {
	dto := PolicyDTO{
		AllowedTools:     setToSlice(p.AllowedTools),
		AllowedDomains:   setToSlice(p.AllowedDomains),
		TokenBudget:      p.TokenBudget,
		LoopThreshold:    p.LoopThreshold,
		MaxFanout:        p.MaxFanout,
		FailClosedTypes:  setToSlice(p.FailClosedTypes),
		StripInjection:   p.StripInjection,
		QuarantinedTools: setToSlice(p.QuarantinedTools),
		ShellTools:       setToSlice(p.ShellTools),
	}
	if len(p.RoleGrants) > 0 {
		dto.RoleGrants = make(map[string][]string, len(p.RoleGrants))
		for role, tools := range p.RoleGrants {
			dto.RoleGrants[role] = setToSlice(tools)
		}
	}
	if len(p.ArgPatterns) > 0 {
		dto.ArgPatterns = make([]ArgPatternDTO, len(p.ArgPatterns))
		for i, ap := range p.ArgPatterns {
			dto.ArgPatterns[i] = ArgPatternDTO{
				Type:     ap.Type,
				Severity: string(ap.Severity),
				Pattern:  ap.Re.String(),
			}
		}
	}
	return dto
}

func (dto PolicyDTO) ToPolicy() Policy {
	p := Policy{
		AllowedTools:     sliceToSet(dto.AllowedTools),
		AllowedDomains:   sliceToSet(dto.AllowedDomains),
		TokenBudget:      dto.TokenBudget,
		LoopThreshold:    dto.LoopThreshold,
		MaxFanout:        dto.MaxFanout,
		FailClosedTypes:  sliceToSet(dto.FailClosedTypes),
		StripInjection:   dto.StripInjection,
		QuarantinedTools: sliceToSet(dto.QuarantinedTools),
		ShellTools:       sliceToSet(dto.ShellTools),
	}
	if len(dto.RoleGrants) > 0 {
		p.RoleGrants = make(map[string]map[string]struct{}, len(dto.RoleGrants))
		for role, tools := range dto.RoleGrants {
			p.RoleGrants[role] = sliceToSet(tools)
		}
	}
	for _, ap := range dto.ArgPatterns {
		if ap.Pattern == "" || ap.Type == "" {
			continue
		}
		re, err := regexp.Compile(ap.Pattern)
		if err != nil {
			continue
		}
		p.ArgPatterns = append(p.ArgPatterns, ArgPattern{
			Re:       re,
			Type:     ap.Type,
			Severity: parseSeverity(ap.Severity),
		})
	}
	return p
}

func setToSlice(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	return out
}

func sliceToSet(vals []string) map[string]struct{} {
	if len(vals) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	return set
}
