package mitm

import (
	"net/netip"
	"strings"
)

// Rewrite is a declarative module rewrite rule.
type Rewrite struct {
	// Phase: url / header / body / request-header / response-header / request-body / response-body
	Phase   string `json:"phase"`
	Pattern string `json:"pattern"`
	Target  string `json:"target"`
	Flag    string `json:"flag"`
	Search  string `json:"search"`
	Name    string `json:"name"`
	Value   string `json:"value"`
}

// Script is a module script (Surge script phase, pattern and source).
type Script struct {
	// Phase: http-request / http-response
	Phase       string `json:"phase"`
	Pattern     string `json:"pattern"`
	Content     string `json:"content"`
	Argument    string `json:"argument"`
	Engine      string `json:"engine"`
	NodeAddress string `json:"nodeAddress"`
}

// CronScript is a scheduled (cron) script executed by the in-process scheduler.
type CronScript struct {
	Name        string `json:"name"`
	Schedule    string `json:"schedule"` // 5-field cron: min hour day month weekday
	Content     string `json:"content"`
	Argument    string `json:"argument"`
	Enabled     bool   `json:"enabled"`
	NodeAddress string `json:"nodeAddress"`
}

// JqRule is a Surge [Body Rewrite] jq expression.
type JqRule struct {
	// Phase: http-request-jq / http-response-jq
	Phase   string `json:"phase"`
	Pattern string `json:"pattern"`
	Expr    string `json:"expr"`
}

// HTTPRule is a module URL-REGEX/USER-AGENT rule evaluated at the MITM HTTP layer.
type HTTPRule struct {
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Policy  string `json:"policy"`
}

// LocalResponse is a Surge [Map Local] rule: return a fixed local response.
type LocalResponse struct {
	Pattern string   `json:"pattern"`
	Data    string   `json:"data"`
	Status  int      `json:"status"`
	Headers []string `json:"headers"`
}

// RulesFile is stored outside the main config to keep the YAML/IPC payload small.
type RulesFile struct {
	Rewrites       []Rewrite       `json:"rewrites"`
	Scripts        []Script        `json:"scripts"`
	JqRules        []JqRule        `json:"bodyJq"`
	LocalResponses []LocalResponse `json:"locals"`
	HTTPRules      []HTTPRule      `json:"httpRules"`
}

// Config is the runtime configuration of the built-in TLS interception layer.
type Config struct {
	Enable         bool
	Domains        []string
	ExcludeDomains []string
	CaptureBody    bool
	MaxBodySize    int
	// UpstreamFingerprint 上游 TLS ClientHello 指纹(如 chrome)。空 = 不强伪, 仅补 ALPN=http/1.1。
	UpstreamFingerprint string
	// StrictPassthrough 严格透传原始请求头(保大小写/顺序/重复头)。默认 true。
	StrictPassthrough bool
	Rewrites       []Rewrite
	Scripts        []Script
	JqRules        []JqRule
	LocalResponses []LocalResponse
	HTTPRules      []HTTPRule
}

func normalizeDomain(domain string) string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.TrimPrefix(domain, ".")
	return domain
}

func matchDomain(host string, pattern string) bool {
	host = normalizeDomain(host)
	pattern = normalizeDomain(pattern)
	if host == "" || pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // keep leading dot
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	}
	// ★ 任意位置通配(如 interface*.music.163.com): Surge/Loon 模块常用中间 * 语义,
	//   原实现只支持 *.domain / 全量 * , 导致 interface3.music.163.com 不匹配 →
	//   MITM 不解密 → 模块脚本永不触发("网易云解锁失效"根因)。
	if strings.Contains(pattern, "*") {
		return wildcardMatch(host, pattern)
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

// wildcardMatch 支持 * 出现在任意位置的 glob 匹配(双指针回溯, 无正则开销)。
func wildcardMatch(s, p string) bool {
	i, j := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		if j < len(p) && p[j] == s[i] {
			i++
			j++
		} else if j < len(p) && p[j] == '*' {
			star = j
			mark = i
			j++
		} else if star != -1 {
			j = star + 1
			mark++
			i = mark
		} else {
			return false
		}
	}
	for j < len(p) && p[j] == '*' {
		j++
	}
	return j == len(p)
}

// Match reports whether the host should be intercepted.
func (c *Config) Match(host string) bool {
	if c == nil || !c.Enable {
		return false
	}
	for _, pattern := range c.ExcludeDomains {
		if matchDomain(host, pattern) {
			return false
		}
	}
	if len(c.Domains) == 0 {
		return false
	}
	for _, pattern := range c.Domains {
		if matchDomain(host, pattern) {
			return true
		}
	}
	return false
}

// MatchAddr is a helper for metadata that carries an IP instead of a domain.
func MatchAddr(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsValid()
}
