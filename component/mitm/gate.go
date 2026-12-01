package mitm

import (
	"regexp/syntax"
	"strings"
)

// 规则门控(对齐 ProjectClash ModuleGate, 精简为 Aho-Corasick 字面量预筛):
// 几百条 rewrite/locals/jq 规则逐条正则匹配 URL 是 O(N) 的每请求开销;
// 先从每条 pattern 提取"必然出现的字面量"作为必要条件, 一次 AC 扫描 URL
// 得到命中字面量集, 跳过字面量必然不出现的规则。
//
// 安全性(宁可多跑不可漏跑):
//   - 只有"所有匹配串必含"的字面量才作 needle: OpLiteral/OpConcat/OpCapture/
//     OpPlus/OpRepeat(min>=1)/OpAlternate(分支并集)递归收集;
//     OpQuest/OpStar/OpRepeat(min==0)(可选出现)与 ! 取反分支一律不收集;
//   - pattern 解析失败 / 无必要字面量 / fold 字面量含非 ASCII → 该规则 ungated(每次跑);
//   - 规则总数 < minGateRules 时门控收益为负, 直接 nil(全量直通)。
const (
	minGateRules   = 24
	minNeedleRunes = 3
)

type gateTrieNode struct {
	next map[byte]*gateTrieNode
	fail *gateTrieNode
	out  []int
}

type urlGate struct {
	ruleCount  int
	exactRoot  *gateTrieNode
	foldRoot   *gateTrieNode
	needleBits int
	ruleNeedles [][]int32 // ruleIdx -> needle ids; nil = ungated(每次跑)
}

// gateScan 每请求一次的扫描上下文, 缓存"URL 版本 -> 命中位图",
// URL 被 rewrite 改写后自动重扫。
type gateScan struct {
	gate     *urlGate
	url      string
	scanned  bool
	exactHit []uint64
	foldHit  []uint64
}

// newURLGate 从 patterns(与规则数组同序)构建门控; 收益不足或不可安全
// 预筛时返回 nil(全量直通)。patterns 内部组合(!/||/&&)语义与 rewriteMatches 一致。
func newURLGate(patterns []string) *urlGate {
	if len(patterns) < minGateRules {
		return nil
	}
	g := &urlGate{
		ruleCount:   len(patterns),
		exactRoot:   &gateTrieNode{},
		ruleNeedles: make([][]int32, len(patterns)),
	}
	needleID := int32(0)
	exactTrie := map[string]int32{} // needle 去重
	foldTrie := map[string]int32{}

	for i, pattern := range patterns {
		p := strings.TrimSpace(pattern)
		if p == "" {
			continue // 无条件规则(空 pattern 恒匹配) → ungated
		}
		exactLits, foldLits, ok := extractGateLiterals(p)
		if !ok {
			continue
		}
		ids := make([]int32, 0, len(exactLits)+len(foldLits))
		for _, lit := range exactLits {
			if id, ok := exactTrie[lit]; ok {
				ids = append(ids, id)
				continue
			}
			id := needleID
			needleID++
			exactTrie[lit] = id
			insertNeedle(g.exactRoot, []byte(lit), int(id))
			ids = append(ids, id)
		}
		for _, lit := range foldLits {
			if id, ok := foldTrie[lit]; ok {
				ids = append(ids, id)
				continue
			}
			id := needleID
			needleID++
			foldTrie[lit] = id
			if g.foldRoot == nil {
				g.foldRoot = &gateTrieNode{}
			}
			insertNeedle(g.foldRoot, []byte(lit), int(id))
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			continue
		}
		g.ruleNeedles[i] = ids
	}
	if needleID == 0 {
		return nil
	}
	g.needleBits = int(needleID)
	buildFailLinks(g.exactRoot)
	if g.foldRoot != nil {
		buildFailLinks(g.foldRoot)
	}
	return g
}

// extractGateLiterals 从单条 pattern(含 !/||/&& 组合)提取必要字面量:
// exactLits: 大小写敏感 needle(原样); foldLits: 忽略大小写 needle(小写, 仅 ASCII)。
// ok=false 表示无法安全预筛(全部或部分分支不可靠时保守放弃)。
func extractGateLiterals(pattern string) (exactLits []string, foldLits []string, ok bool) {
	parts := splitGatePattern(pattern)
	if len(parts) == 0 {
		return nil, nil, false
	}
	for _, part := range parts {
		re, err := syntax.Parse(part, syntax.Perl)
		if err != nil {
			return nil, nil, false
		}
		collectLiterals(re, &exactLits, &foldLits, false)
	}
	if len(exactLits) == 0 && len(foldLits) == 0 {
		return nil, nil, false
	}
	return exactLits, foldLits, true
}

// splitGatePattern 按组合语义拆出全部"正向匹配"子模式:
// || 与 && 的所有分支都要(分支字面量并集仍是必要条件);
// ! 取反分支的字面量是"反向必要"(不出现才匹配), 不能作 gate 依据, 丢弃——
// 若整条 pattern 只有取反分支则调用方拿不到 needle → ungated(保守安全)。
func splitGatePattern(p string) []string {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if strings.HasPrefix(p, "!") {
		return nil
	}
	if strings.Contains(p, "||") {
		var parts []string
		for _, part := range strings.Split(p, "||") {
			parts = append(parts, splitGatePattern(part)...)
		}
		return parts
	}
	if strings.Contains(p, "&&") {
		var parts []string
		for _, part := range strings.Split(p, "&&") {
			parts = append(parts, splitGatePattern(part)...)
		}
		return parts
	}
	return []string{p}
}

// collectLiterals 递归收集"所有匹配串必含"的字面量。
// optional=true 的子树(Quest/Star/Repeat{min:0})不再深入。
func collectLiterals(re *syntax.Regexp, exactLits *[]string, foldLits *[]string, optional bool) {
	if re == nil || optional {
		return
	}
	switch re.Op {
	case syntax.OpLiteral:
		runes := re.Rune
		if len(runes) < minNeedleRunes {
			return
		}
		lit := string(runes)
		if re.Flags&syntax.FoldCase != 0 {
			lower := strings.ToLower(lit)
			for i := 0; i < len(lower); i++ {
				if lower[i] >= 0x80 {
					return // 非 ASCII fold 边缘不收, 保守由上层 ungated
				}
			}
			*foldLits = append(*foldLits, lower)
			return
		}
		*exactLits = append(*exactLits, lit)
	case syntax.OpConcat, syntax.OpCapture, syntax.OpPlus:
		for _, sub := range re.Sub {
			collectLiterals(sub, exactLits, foldLits, false)
		}
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			collectLiterals(sub, exactLits, foldLits, false)
		}
	case syntax.OpRepeat:
		min := re.Min
		for _, sub := range re.Sub {
			collectLiterals(sub, exactLits, foldLits, min == 0)
		}
	case syntax.OpStar, syntax.OpQuest:
		// 可选出现: 不收集
	default:
		// OpAnyChar/OpCharClass/OpBeginText 等无字面量贡献
	}
}

func insertNeedle(root *gateTrieNode, needle []byte, id int) {
	node := root
	for _, b := range needle {
		if node.next == nil {
			node.next = make(map[byte]*gateTrieNode)
		}
		next := node.next[b]
		if next == nil {
			next = &gateTrieNode{}
			node.next[b] = next
		}
		node = next
	}
	node.out = append(node.out, id)
}

func buildFailLinks(root *gateTrieNode) {
	root.fail = root
	queue := make([]*gateTrieNode, 0, 64)
	for _, child := range root.next {
		child.fail = root
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for b, child := range cur.next {
			fail := cur.fail
			for fail != root && fail.next[b] == nil {
				fail = fail.fail
			}
			if next, ok := fail.next[b]; ok && next != child {
				child.fail = next
			} else {
				child.fail = root
			}
			child.out = append(child.out, child.fail.out...)
			queue = append(queue, child)
		}
	}
}

func scanTrie(root *gateTrieNode, s string, hit []uint64) {
	if root == nil {
		return
	}
	node := root
	for i := 0; i < len(s); i++ {
		b := s[i]
		for node != root && node.next[b] == nil {
			node = node.fail
		}
		if next, ok := node.next[b]; ok {
			node = next
		} else {
			node = root
		}
		for _, id := range node.out {
			if id >= 0 && id < len(hit)*64 {
				hit[id/64] |= 1 << (uint(id) % 64)
			}
		}
	}
}

func (g *urlGate) newScan() *gateScan {
	if g == nil {
		return nil
	}
	return &gateScan{gate: g}
}

// allows 判断 ruleIdx 规则是否可能匹配 url(必要条件预筛):
// true = 需跑真正的正则; false = 必然不匹配, 可跳过。
// nil receiver/scan 一律 true(保守)。
func (s *gateScan) allows(url string, ruleIdx int) bool {
	if s == nil || s.gate == nil {
		return true
	}
	g := s.gate
	if ruleIdx < 0 || ruleIdx >= g.ruleCount {
		return true
	}
	needles := g.ruleNeedles[ruleIdx]
	if needles == nil {
		return true // ungated
	}
	if !s.scanned || s.url != url {
		s.url = url
		s.scanned = true
		words := (g.needleBits + 63) / 64
		if s.exactHit == nil {
			s.exactHit = make([]uint64, words)
			s.foldHit = make([]uint64, words)
		} else {
			for i := range s.exactHit {
				s.exactHit[i] = 0
			}
			for i := range s.foldHit {
				s.foldHit[i] = 0
			}
		}
		scanTrie(g.exactRoot, url, s.exactHit)
		if g.foldRoot != nil {
			scanTrie(g.foldRoot, strings.ToLower(url), s.foldHit)
		}
	}
	for _, id := range needles {
		word := id / 64
		bit := uint64(1) << (uint(id) % 64)
		if s.exactHit[word]&bit != 0 || s.foldHit[word]&bit != 0 {
			return true
		}
	}
	return false
}
