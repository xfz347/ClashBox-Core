package mitm

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func mkGate(patterns []string) *urlGate {
	return newURLGate(patterns)
}

func TestGateBelowMinRulesReturnsNil(t *testing.T) {
	patterns := make([]string, minGateRules-1)
	for i := range patterns {
		patterns[i] = `api\.example\.com/v` + string(rune('a'+i))
	}
	if g := mkGate(patterns); g != nil {
		t.Fatalf("below minGateRules should return nil")
	}
}

func TestGateLiteralMatchAndSkip(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `feed` + string(rune('A'+i)) + `\.example\.com/api`
	}
	g := mkGate(patterns)
	if g == nil {
		t.Fatal("gate should be built")
	}
	scan := g.newScan()
	// 命中第一条 needle(大小写敏感)
	if !scan.allows("https://feedA.example.com/api/x", 0) {
		t.Fatal("url containing literal should pass gate")
	}
	// 大小写不匹配时跳过(needle 为 feedA, url 是 feeda)
	if scan.allows("https://feeda.example.com/api/x", 0) {
		t.Fatal("case-sensitive needle must not match different case")
	}
	// 不含任何 needle
	if scan.allows("https://other.domain.org/path", 0) {
		t.Fatal("url without literal should be skipped")
	}
	if scan.allows("https://other.domain.org/path", minGateRules-1) {
		t.Fatal("url without literal should be skipped (last rule)")
	}
	// ungated(空 pattern) 恒通过——手动构造
	patterns[1] = ""
	g2 := mkGate(patterns)
	scan2 := g2.newScan()
	if !scan2.allows("https://anything.org/", 1) {
		t.Fatal("empty pattern rule must be ungated (always pass)")
	}
}

func TestGateOptionalSegmentNotCollected(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `example\.com/feed` // (\?.*)? 可选段不含必要字面量
		if i == 0 {
			patterns[0] = `example\.com/feed(\?.*)?$`
		}
	}
	g := mkGate(patterns)
	scan := g.newScan()
	// "/feed?x=1" 命中 "/feed"; 纯 "/feed" 也命中; "other" 不命中
	if !scan.allows("https://example.com/feed?x=1", 0) {
		t.Fatal("url with needle should pass")
	}
	if !scan.allows("https://example.com/feed", 0) {
		t.Fatal("url with needle (no optional part) should pass")
	}
	if scan.allows("https://example.com/other", 0) {
		t.Fatal("url without needle should skip")
	}
}

func TestGateAlternateAndNegation(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `placeholder` + string(rune('a'+i)) + `\.com`
	}
	patterns[0] = `a\.example\.com|b\.example\.com`
	g := mkGate(patterns)
	scan := g.newScan()
	if !scan.allows("https://b.example.com/x", 0) {
		t.Fatal("alternate second branch literal should pass")
	}
	if scan.allows("https://c.example.com/x", 0) {
		t.Fatal("no branch matched should skip")
	}
	// 取反分支: 无正向字面量 → ungated 恒通过
	patterns[1] = `!ads\.tracker\.com`
	g2 := mkGate(patterns)
	scan2 := g2.newScan()
	if !scan2.allows("https://anything.org/", 1) {
		t.Fatal("negation-only pattern must be ungated (always pass)")
	}
}

func TestGateFoldCase(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `placeholder` + string(rune('a'+i)) + `\.com`
	}
	patterns[0] = `(?i)api\.Example\.com`
	g := mkGate(patterns)
	scan := g.newScan()
	if !scan.allows("https://API.EXAMPLE.COM/v1", 0) {
		t.Fatal("fold needle should match upper-case url")
	}
	if !scan.allows("https://api.example.com/v1", 0) {
		t.Fatal("fold needle should match lower-case url")
	}
	if scan.allows("https://api.other.com/v1", 0) {
		t.Fatal("no needle match should skip")
	}
}

func TestGateURLVersionInvalidation(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `placeholder` + string(rune('a'+i)) + `\.com`
	}
	patterns[0] = `old\.example\.com`
	patterns[1] = `new\.example\.com`
	g := mkGate(patterns)
	scan := g.newScan()
	if scan.allows("https://new.example.com/", 0) {
		t.Fatal("rule0 needle absent should skip")
	}
	if !scan.allows("https://new.example.com/", 1) {
		t.Fatal("rule1 needle present should pass")
	}
	// URL 变化(模拟 url rewrite 改写): rule0 needle 现在出现
	if !scan.allows("https://old.example.com/", 0) {
		t.Fatal("after url change, rule0 needle present should pass")
	}
}

// TestGateNecessityFuzz 随机验证必要条件: gate 判 false ⇒ 正则必不匹配。
func TestGateNecessityFuzz(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	fragments := []string{
		`api\.example\.com`, `feed`, `\.json`, `ad\.tracker\.net`, `video`,
		`(?i)Shop`, `h[0-9]+\.cdn\.org`, `(img|pic)\.site\.com`,
		`optional(` + `x` + `)?part`, `.*`, `[a-z]+`, `end$`,
	}
	suffixes := []string{"", `$`, `/path`, `(\?.*)?`, `.*`}
	urls := []string{
		"https://api.example.com/feed",
		"https://API.EXAMPLE.COM/FEED",
		"https://ad.tracker.net/x?sig=1",
		"https://h3.cdn.org/video/img/pic.site.com/a.json",
		"https://shop.site.com/SHOP/pic.site.com",
		"https://other.org/none.json",
		"https://optionalpartx.io/",
		"https://optionalpart.io/",
		"http://plain.host/",
	}
	for round := 0; round < 200; round++ {
		patterns := make([]string, minGateRules)
		for i := range patterns {
			f := fragments[rng.Intn(len(fragments))]
			s := suffixes[rng.Intn(len(suffixes))]
			patterns[i] = f + s
		}
		g := newURLGate(patterns)
		if g == nil {
			continue
		}
		scan := g.newScan()
		for _, u := range urls {
			for i, p := range patterns {
				allowed := scan.allows(u, i)
				if !allowed {
					// 必要条件: gate 跳过 ⇒ 真正的 rewriteMatches 也必须不匹配
					if rewriteMatches(p, u) {
						t.Fatalf("gate skipped but pattern matches: pattern=%q url=%q", p, u)
					}
				}
			}
		}
	}
}

// TestGateOverlappingNeedles AC 自动机重叠 needle 与 fail 链正确性。
func TestGateOverlappingNeedles(t *testing.T) {
	patterns := make([]string, minGateRules)
	for i := range patterns {
		patterns[i] = `needle` + string(rune('a'+i))
	}
	patterns[0] = `abc`
	patterns[1] = `bcd`
	patterns[2] = `abcd`
	g := mkGate(patterns)
	scan := g.newScan()
	if !scan.allows("xxabcyy", 0) {
		t.Fatal("abc should hit")
	}
	if !scan.allows("xxbcdyy", 1) {
		t.Fatal("bcd should hit")
	}
	if !scan.allows("xabcdy", 2) {
		t.Fatal("abcd should hit")
	}
	if scan.allows("xabyd", 2) {
		t.Fatal("abcd absent should skip")
	}
}

func TestGateComboPatternSplit(t *testing.T) {
	parts := splitGatePattern(`a\.com&&b\.com`)
	if len(parts) != 2 {
		t.Fatalf("&& split expect 2, got %d", len(parts))
	}
	parts = splitGatePattern(`a\.com||b\.com`)
	if len(parts) != 2 {
		t.Fatalf("|| split expect 2, got %d", len(parts))
	}
	if parts := splitGatePattern(`!skip\.com`); parts != nil {
		t.Fatalf("negation expect nil, got %v", parts)
	}
	// 组合含取反分支: &&a&&!b → 拆出 a(!b 丢弃), a 的字面量仍必要
	parts = splitGatePattern(`a\.com&&!b\.com`)
	if len(parts) != 1 || parts[0] != `a\.com` {
		t.Fatalf("negated branch should be dropped: %v", parts)
	}
}

// TestGateRealWorldModulePatterns 真实模块 pattern 抽样回归。
func TestGateRealWorldModulePatterns(t *testing.T) {
	patterns := []string{
		`^https?:\/\/(www\.iqiyi\.com|player\.video\.iqiyi\.com)\/(.?u003dtv|.?u003dplayer|kuaibo|wasm|v\d+)`,
		`^https?:\/\/gateway\.icut above\.com`, // 无效占位
		`^https?:\/\/acs\.m\.taobao\.com\/gw\/mtop\.(.*)`,
		`^https?:\/\/(api|app)\.biliintent\.com`,
		`^https?:\/\/music\.163\.com\/eapi`,
		`(?i)^https?:\/\/sg\.api\.qihoosdk\.com`,
	}
	for len(patterns) < minGateRules {
		patterns = append(patterns, `filler`+strings.Repeat("x", len(patterns))+`\.domain\.com`)
	}
	urls := map[string][]int{
		"https://acs.m.taobao.com/gw/mtop.taobao.idlehome.home.nextfresh": {2},
		"https://player.video.iqiyi.com/v1":                              {0},
		"https://app.biliintent.com/x":                                   {3},
		"https://music.163.com/eapi/xx":                                  {4},
		"https://SG.API.QIHOOSDK.COM/a":                                  {5},
		"https://unrelated.io/none":                                      {},
	}
	g := newURLGate(patterns)
	if g == nil {
		t.Fatal("gate expected")
	}
	scan := g.newScan()
	for u, expectIdx := range urls {
		for i, p := range patterns {
			allowed := scan.allows(u, i)
			if rewriteMatches(p, u) && !allowed {
				t.Fatalf("pattern matches but gate skipped: pattern=%q url=%q", p, u)
			}
		}
		for _, i := range expectIdx {
			if !scan.allows(u, i) {
				t.Fatalf("expected rule %d to pass for %s", i, u)
			}
		}
	}
	_ = regexp.MustCompile // 保留 regexp 引用(文档性)
}
