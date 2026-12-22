package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/itchyny/gojq"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/net/http2"

	C "github.com/metacubex/mihomo/constant"
)

// DialFunc dials the target through the normal mihomo rule/outbound pipeline.
// binaryBodyLimit 二进制响应体在命中脚本/规则时的最大缓存量, 超出按流式原样透传
const binaryBodyLimit = 64 * 1024

type DialFunc func(metadata *C.Metadata) (net.Conn, error)

type compiledRewrite struct {
	phase   string
	pattern string
	target  string
	flag    string
	search  string
	name    string
	value   string
}

var mitmRegexCache sync.Map

// mitmRejectGif 1x1 透明 GIF(43B): QX reject-img 变体的标准应答, App 显示占位空图而非裂图
var mitmRejectGif = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
	0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
	0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
}

func cachedRegex(pattern string) *regexp.Regexp {
	if value, ok := mitmRegexCache.Load(pattern); ok {
		return value.(*regexp.Regexp)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	mitmRegexCache.Store(pattern, re)
	return re
}

// expandLocation: rewrite target / redirect Location 的 $n 展开。
// Go ReplaceAllString/ExpandString 把 "$118.0$3"(Moli-X TikTok 4K 模块)的 "$118" 当组号
// 118(不存在)→空串, "$1" 丢失。这里按"最长存在的组号"贪婪展开, 与 Surge/Loon/QX 客户端
// 行为一致: "$118.0$3" → $1 + "18.0" + $3; 单组 "$1"/"$2" 行为不变。
func expandLocation(re *regexp.Regexp, template, matchStr string) string {
	if !strings.Contains(template, "$") {
		return template
	}
	idx := re.FindStringSubmatchIndex(matchStr)
	if idx == nil {
		return template
	}
	names := re.SubexpNames()
	numGroups := len(names) - 1
	var b strings.Builder
	for i := 0; i < len(template); i++ {
		c := template[i]
		if c != '$' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(template) {
			b.WriteByte(c)
			continue
		}
		next := template[i+1]
		if next == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if next == '{' {
			end := strings.IndexByte(template[i+1:], '}')
			if end < 1 {
				b.WriteByte(c)
				continue
			}
			name := template[i+2 : i+1+end]
			if v, err := strconv.Atoi(name); err == nil {
				if v >= 0 && 2*v+1 < len(idx) && idx[2*v] >= 0 {
					b.WriteString(matchStr[idx[2*v]:idx[2*v+1]])
				}
			} else {
				for gi := 1; gi <= numGroups; gi++ {
					if names[gi] == name && 2*gi+1 < len(idx) && idx[2*gi] >= 0 {
						b.WriteString(matchStr[idx[2*gi]:idx[2*gi+1]])
						break
					}
				}
			}
			i += end + 1
			continue
		}
		if next < '0' || next > '9' {
			b.WriteByte(c)
			continue
		}
		numEnd := i + 1
		for numEnd < len(template) && template[numEnd] >= '0' && template[numEnd] <= '9' {
			numEnd++
		}
		matched := false
		for l := numEnd; l > i+1; l-- {
			v, err := strconv.Atoi(template[i+1 : l])
			if err != nil || v < 0 || v > numGroups || 2*v+1 >= len(idx) {
				continue
			}
			if idx[2*v] >= 0 {
				b.WriteString(matchStr[idx[2*v]:idx[2*v+1]])
			}
			i = l - 1
			matched = true
			break
		}
		if !matched {
			b.WriteByte(c)
		}
	}
	return b.String()
}

var mitmJqCache sync.Map

func cachedJq(expr string) *gojq.Query {
	if value, ok := mitmJqCache.Load(expr); ok {
		return value.(*gojq.Query)
	}
	query, err := gojq.Parse(expr)
	if err != nil {
		query = nil
	}
	mitmJqCache.Store(expr, query)
	return query
}

// LocalResult is a locally generated response after applying request scripts/rewrites.
type LocalResult struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// ExecuteLocal runs request scripts and rewrites without dialing upstream.
func (h *Handler) ExecuteLocal(req *http.Request) *LocalResult {
	if h == nil || !h.Enabled() || req == nil || req.URL == nil {
		return nil
	}
	local := h.applyRequestScripts(req)
	if local == nil {
		local = h.applyRequestRewrites(req)
	}
	if local == nil {
		return nil
	}
	return &LocalResult{Status: local.status, Headers: local.headers, Body: local.body}
}

type localResponse struct {
	status   int
	location string
	body     []byte
	headers  map[string]string
}

type compiledLocalResponse struct {
	pattern string
	data    string
	status  int
	headers map[string]string
}

type compiledJq struct {
	phase   string
	pattern string
	expr    string
}

type compiledHTTPRule struct {
	typ     string
	pattern string
	policy  string
	re      *regexp.Regexp
}

type enginePolicyKey struct{}
type baseMetaKey struct{}

func userAgentPattern(pattern string) string {
	quoted := regexp.QuoteMeta(pattern)
	quoted = strings.ReplaceAll(quoted, `\*`, `.*`)
	quoted = strings.ReplaceAll(quoted, `\?`, `.`)
	return `(?i)^` + quoted + `$`
}

// Handler intercepts TLS connections and relays decrypted HTTP traffic.
// hostFailThreshold 连续握手失败达到该次数触发熔断 bypass
const hostFailThreshold = 3

// hostBypassTTL 熔断时长: 期间该 host 不再被 MITM 拦截(直通), 过期后半开试探一个连接
const hostBypassTTL = 10 * time.Minute

// ★ 钉扎豁免(2026-12-01, 对齐 ProjectClash ModulePinningMonitor 语义):
//   客户端"握手成功却 0 请求静默关闭"(如鸿蒙闲鱼 Flutter 拒解密 goofish 网关)与
//   "握手阶段发 alert 明确拒绝证书"是握手失败熔断检测不到的拒绝方式;
//   窗口内钉扎信号达阈值后运行期豁免该 host(本轮直通不解密, 重启/重载后才重试)。
const pinWindow = 10 * time.Minute      // 钉扎信号累计窗口
const pinThreshold = 3                  // 窗口内信号数达阈值 → 运行期豁免
const silentCloseGap = time.Second      // 静默关闭信号最小间隔(连接池成串预连/回收去重)

// hostBreaker 按 host 记录客户端拒绝解密状态(证书钉扎 App 的熔断器+钉扎豁免)
type hostBreaker struct {
	fails        int
	trippedAt    time.Time
	pinEvents    []time.Time
	exempted     bool
	lastSilentAt time.Time
	served       bool
}

// ★ breakers 提升为包级全局(2026-12-01): 每次 apply/配置变更 executor 会
//   mitm.New() 重建 Handler 并 tunnel.UpdateMITM 替换——实例级状态会被丢弃,
//   钉扎豁免(exempted)/已服务(served)随配置每次变更清零, 钉扎 App 期间反复半残。
//   包级化后所有 Handler 实例共享, 替换不丢; 终态再经 pinstats.go 落盘跨重启。
var (
	breakers = make(map[string]*hostBreaker)
	breakerMu sync.Mutex
)

type Handler struct {
	cfg       *Config
	ca        *CA
	dial      DialFunc
	h2        *http2.Server
	maxActive int32
	active    atomic.Int32
	rewrites  []compiledRewrite
	scripts   []compiledScript
	locals    []compiledLocalResponse
	jqRules   []compiledJq
	httpRules []compiledHTTPRule
	// 上游传输池(按请求 policy 分组), 跨连接复用以减少重复 TLS 握手(CPU/发热)
	transports sync.Map
	// C 项(规则门控): 规则量大时 AC 字面量预筛, 一次扫描跳过必然不匹配的规则
	rewritesGate *urlGate
	localsGate   *urlGate
	jqGate       *urlGate
	// ★ 客户端握手失败熔断(2026-11-27): 钉扎 App(实测抖音 report-api.droiyou.com)
	//   拒绝伪证书 → 上报失败 → SDK 立即重试 → 每秒 20+ 次握手风暴烧 50%+ CPU 致发热。
	//   连续失败达阈值的 host 临时 bypass 直通(不解密但连通), TTL 过期半开试探, 成功即清零。
	//   状态存包级 breakers(见上), Handler 替换不丢。
}

// New creates a MITM handler. dial must not route the connection back into
// the TUN inbound, otherwise intercepted requests will recurse.
func New(cfg *Config, ca *CA, dial DialFunc) *Handler {
	h := &Handler{
		cfg:       cfg,
		ca:        ca,
		dial:      dial,
		h2:        &http2.Server{},
		maxActive: 512,
	}
	for _, rewrite := range cfg.Rewrites {
		h.rewrites = append(h.rewrites, compiledRewrite{
			phase:   strings.ToLower(rewrite.Phase),
			pattern: rewrite.Pattern,
			target:  rewrite.Target,
			flag:    rewrite.Flag,
			search:  rewrite.Search,
			name:    rewrite.Name,
			value:   rewrite.Value,
		})
	}
	for _, script := range cfg.Scripts {
		h.scripts = append(h.scripts, compiledScript{
			phase:    strings.ToLower(script.Phase),
			pattern:  script.Pattern,
			content:  script.Content,
			argument: script.Argument,
			engine:   strings.ToLower(script.Engine),
		})
	}
	for _, local := range cfg.LocalResponses {
		headers := make(map[string]string)
		for _, item := range local.Headers {
			index := strings.IndexByte(item, ':')
			if index > 0 {
				headers[strings.TrimSpace(item[:index])] = strings.TrimSpace(item[index+1:])
			}
		}
		h.locals = append(h.locals, compiledLocalResponse{
			pattern: local.Pattern,
			data:    local.Data,
			status:  local.Status,
			headers: headers,
		})
	}
	for _, rule := range cfg.JqRules {
		h.jqRules = append(h.jqRules, compiledJq{
			phase:   strings.ToLower(rule.Phase),
			pattern: rule.Pattern,
			expr:    rule.Expr,
		})
	}
	for _, rule := range cfg.HTTPRules {
		typ := strings.ToLower(strings.TrimSpace(rule.Type))
		var re *regexp.Regexp
		var err error
		switch typ {
		case "url-regex":
			re, err = regexp.Compile(rule.Pattern)
		case "user-agent":
			re, err = regexp.Compile(userAgentPattern(rule.Pattern))
		default:
			continue
		}
		if err != nil {
			log.Warnln("[MITM] invalid HTTP rule %q: %v", rule.Pattern, err)
			continue
		}
		h.httpRules = append(h.httpRules, compiledHTTPRule{
			typ:     typ,
			pattern: rule.Pattern,
			policy:  strings.TrimSpace(rule.Policy),
			re:      re,
		})
	}
	// C 项(规则门控): 规则量大(>=24)时构建 AC 预筛, 少量规则直通(收益为负)
	rewritePatterns := make([]string, len(h.rewrites))
	for i, r := range h.rewrites {
		rewritePatterns[i] = r.pattern
	}
	h.rewritesGate = newURLGate(rewritePatterns)
	localPatterns := make([]string, len(h.locals))
	for i, l := range h.locals {
		localPatterns[i] = l.pattern
	}
	h.localsGate = newURLGate(localPatterns)
	jqPatterns := make([]string, len(h.jqRules))
	for i, r := range h.jqRules {
		jqPatterns[i] = r.pattern
	}
	h.jqGate = newURLGate(jqPatterns)
	return h
}

func (h *Handler) Enabled() bool {
	return h != nil && h.cfg != nil && h.cfg.Enable
}

// Match reports whether a connection to host should be intercepted.
func (h *Handler) Match(host string) bool {
	// A 项(engineStopped): 引擎级低内存时新会话一律直通不解密(relay untouched)
	if EngineShouldRelay() {
		return false
	}
	if h == nil || h.cfg == nil || !h.cfg.Match(host) {
		return false
	}
	return !isHostBypassed(host)
}

// MatchDebug 诊断用: 拆解 Match 的三个子原因, 便于定位为何某 host 不被拦截。
func (h *Handler) MatchDebug(host string) (engineRelay, enabled, domainMatch, bypassed bool) {
	engineRelay = EngineShouldRelay()
	if h == nil || h.cfg == nil {
		return
	}
	enabled = h.cfg.Enable
	domainMatch = h.cfg.Match(host)
	bypassed = isHostBypassed(host)
	return
}

// isHostBypassed 判断 host 是否应跳过 MITM:
//  1. 运行期豁免(钉扎): 客户端明确拒绝解密, 本轮不再拦截;
//  2. 熔断 bypass 期: TTL 已过期则惰性清除(半开: 下次放行试探)。
func isHostBypassed(host string) bool {
	breakerMu.Lock()
	defer breakerMu.Unlock()
	b, ok := breakers[host]
	if !ok {
		return false
	}
	if b.exempted {
		return true
	}
	if !b.trippedAt.IsZero() && time.Since(b.trippedAt) >= hostBypassTTL {
		delete(breakers, host)
		return false
	}
	return !b.trippedAt.IsZero()
}

// breakerLocked 取或建 host 条目; 超容量时先清理过期条目(须持锁调用)。
func breakerLocked(host string) *hostBreaker {
	b, ok := breakers[host]
	if ok {
		return b
	}
	if len(breakers) >= 512 {
		now := time.Now()
		for k, v := range breakers {
			if !v.exempted && !v.trippedAt.IsZero() && now.Sub(v.trippedAt) >= hostBypassTTL {
				delete(breakers, k)
			}
		}
	}
	b = &hostBreaker{}
	breakers[host] = b
	return b
}

// isRemoteTLSAlert 识别 TCP TLS 握手阶段客户端发来的 alert 拒绝:
// Go 标准库仅在 QUIC 路径把 remote alert 包装为 tls.AlertError
// (crypto/tls/conn.go: "if c.quic != nil" 分支), TCP 路径返回的是
// net.OpError{Op:"remote error", Err: alert(n)}(conn.go readRecordOrCCS),
// alert 为未导出类型无法断言——以 Op=="remote error" 判定, 该 Op 值
// 仅由 crypto/tls 构造, 语义唯一。实测: 小红书鸿蒙版 edith/www 域名
// 发 unknown certificate alert(证书钉扎), 若不识别此形态会误入熔断档,
// 每 10 分钟半开重试风暴。
func isRemoteTLSAlert(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "remote error"
}

// recordHostFail 记录一次客户端握手失败(网络类: 超时/EOF/重置),
// 连续达阈值触发熔断(打一条 Warn 供排查, 之后静默)。
func recordHostFail(host string) {
	breakerMu.Lock()
	b := breakerLocked(host)
	b.fails++
	if b.fails >= hostFailThreshold && b.trippedAt.IsZero() {
		b.trippedAt = time.Now()
		breakerMu.Unlock()
		log.Warnln("[MITM] host %s 连续 %d 次客户端握手失败(疑似证书钉扎), 熔断 bypass %s: 期间该域名直通不解密",
			host, b.fails, hostBypassTTL)
		addPinningRecord(host, fmt.Sprintf("连续 %d 次握手失败(疑似证书钉扎), 已熔断直通 %s, 期间模块脚本/重写对该域名不生效", b.fails, hostBypassTTL))
		return
	}
	breakerMu.Unlock()
}

// recordHostPinSignal 记录一次客户端"明确拒绝解密"信号(握手 alert 拒绝证书 /
// 握手成功后 0 请求静默关闭)。窗口内达阈值 → 运行期豁免(本轮直通不解密,
// 与 ProjectClash "relayed untouched for the rest of this run" 同语义)。
func recordHostPinSignal(host string, reason string) {
	breakerMu.Lock()
	b := breakerLocked(host)
	if b.exempted || b.served {
		breakerMu.Unlock()
		return
	}
	now := time.Now()
	kept := b.pinEvents[:0]
	for _, t := range b.pinEvents {
		if now.Sub(t) < pinWindow {
			kept = append(kept, t)
		}
	}
	b.pinEvents = append(kept, now)
	if len(b.pinEvents) >= pinThreshold {
		b.exempted = true
		breakerMu.Unlock()
		pinSignalsTotal.Add(1)
		log.Warnln("[MITM] host %s 窗口内 %d 次拒绝解密(%s), 疑似证书钉扎/ECH, 运行期豁免: 本轮该域名直通不解密",
			host, len(b.pinEvents), reason)
		addPinningRecord(host, fmt.Sprintf("App 拒绝解密(%s), 疑似证书钉扎, 已豁免直通: 模块脚本/重写对该域名不生效", reason))
		go SavePinState()
		return
	}
	breakerMu.Unlock()
}

// recordHostSilentClose 记录握手成功后客户端未发出任何请求即关闭:
// 客户端在完成 TLS 握手(服务端视角成功, 无失败日志)后校验证书失败/ECH 校验失败,
// 直接关连接不发请求——这是熔断器唯一检测不到的拒绝方式(闲鱼 goofish 实测模式)。
// 1 秒内的重复关闭视为同一事件(连接池成串预连/回收防误伤)。
func recordHostSilentClose(host string) {
	breakerMu.Lock()
	b := breakerLocked(host)
	if b.exempted || b.served {
		breakerMu.Unlock()
		return
	}
	now := time.Now()
	if now.Sub(b.lastSilentAt) < silentCloseGap {
		breakerMu.Unlock()
		return
	}
	b.lastSilentAt = now
	kept := b.pinEvents[:0]
	for _, t := range b.pinEvents {
		if now.Sub(t) < pinWindow {
			kept = append(kept, t)
		}
	}
	b.pinEvents = append(kept, now)
	if len(b.pinEvents) >= pinThreshold {
		b.exempted = true
		breakerMu.Unlock()
		silentTotal.Add(1)
		log.Warnln("[MITM] host %s 窗口内 %d 次握手后无请求即关闭(疑似客户端证书校验拒绝/ECH), 运行期豁免: 本轮该域名直通不解密",
			host, len(b.pinEvents))
		go SavePinState()
		return
	}
	breakerMu.Unlock()
}

// recordHostServed 标记该 host 已有请求成功送达(客户端接受解密并发出请求);
// 此后该 host 的静默关闭视为连接池正常回收, 不再计入钉扎信号(防误报)。
func recordHostServed(host string) {
	breakerMu.Lock()
	b, ok := breakers[host]
	if !ok {
		breakerMu.Unlock()
		return
	}
	first := !b.served
	b.served = true
	b.pinEvents = nil
	breakerMu.Unlock()
	if first {
		servedTotal.Add(1)
		go SavePinState()
	}
}

// recordHostOK 握手成功: 只清零网络类失败计数(钉扎豁免状态保留——
// 客户端可能握手"成功"后在证书校验阶段才拒绝, 不能因此重置钉扎累计)。
func recordHostOK(host string) {
	breakerMu.Lock()
	defer breakerMu.Unlock()
	if b, ok := breakers[host]; ok {
		b.fails = 0
		b.trippedAt = time.Time{}
	}
}

// CA returns the root CA used by this handler.
func (h *Handler) CA() *CA {
	return h.ca
}

// Handle performs the server-side TLS handshake and serves the decrypted
// HTTP requests until the connection is closed.
func (h *Handler) Handle(conn net.Conn, metadata *C.Metadata) {
	if !h.Enabled() || h.ca == nil {
		return
	}
	if cur := h.active.Add(1); cur > h.maxActive {
		h.active.Add(-1)
		log.Warnln("[MITM] active connections %d exceeds limit %d, closing connection to %s", cur, h.maxActive, metadata.Host)
		return
	}
	defer h.active.Add(-1)

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var tlsConn *tls.Conn
	var httpConn net.Conn = conn
	// ★ 非 80 端口一律尝试 TLS 握手: 支持 18443 等非标 HTTPS 端口(个税等政务 App);
	//   80 端口保持明文转发。握手失败会关闭连接(仅影响 MITM 列表内域名)
	if metadata.DstPort != 80 {
		tlsConn = tls.Server(conn, &tls.Config{
			GetCertificate: h.ca.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
			MinVersion:     tls.VersionTLS12,
		})
		httpConn = tlsConn
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := tlsConn.HandshakeContext(ctx)
		cancel()
		if err != nil {
			// ★ 失败分档: 客户端发 TLS alert 明确拒绝(证书钉扎/独立证书池校验失败)
			//   计为钉扎信号(运行期豁免候选); 网络类错误(超时/EOF/重置)才走熔断。
			var alertErr tls.AlertError
			if errors.As(err, &alertErr) || isRemoteTLSAlert(err) {
				recordHostPinSignal(metadata.Host, "握手alert拒绝: "+err.Error())
			} else {
				recordHostFail(metadata.Host)
			}
			log.Debugln("[MITM] TLS handshake for %s failed: %v", metadata.Host, err)
			_ = tlsConn.Close()
			return
		}
		recordHostOK(metadata.Host)
		_ = tlsConn.SetDeadline(time.Time{})
	} else {
		// HTTP 80: 明文转发, 不做 TLS 握手
		_ = conn.SetDeadline(time.Time{})
	}
	defer httpConn.Close()

	var served atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Store(true)
		h.serveHTTP(w, r, metadata, tlsConn)
	})

	if tlsConn != nil && tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		h.h2.ServeConn(tlsConn, &http2.ServeConnOpts{Handler: handler})
		// h2 连接结束: 全程 0 个流 = 客户端握手"成功"后拒绝发请求(证书校验失败/ECH),
		// 这是闲鱼 goofish 模式; 计钉扎信号。
		if !served.Load() {
			recordHostSilentClose(metadata.Host)
		}
		return
	}

	listener := newSingleConnListener(httpConn)
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// 连接关闭(或 hijack)时唤醒单连接 listener, 使 Serve 只在连接处理完后退出
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				listener.notifyClosed()
			}
		},
	}
	_ = server.Serve(listener)
	// h1 连接结束(TLS): 0 请求关闭与 h2 同理计钉扎信号(80 明文不适用, 无解密语义)。
	if tlsConn != nil && !served.Load() {
		recordHostSilentClose(metadata.Host)
	}
}

func (h *Handler) transportFor(policy string) *http.Transport {
	if v, ok := h.transports.Load(policy); ok {
		return v.(*http.Transport)
	}
	tr := h.buildTransport()
	actual, _ := h.transports.LoadOrStore(policy, tr)
	return actual.(*http.Transport)
}

func (h *Handler) buildTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				host = address
				portText = "443"
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			if err != nil {
				return nil, err
			}
			var base *C.Metadata
			if v := ctx.Value(baseMetaKey{}); v != nil {
				if m, ok := v.(*C.Metadata); ok {
					base = m
				}
			}
			var meta *C.Metadata
			if base != nil {
				meta = base.Clone()
			} else {
				meta = &C.Metadata{}
			}
			meta.Host = normalizeDomain(host)
			meta.DstIP = netip.Addr{}
			meta.DstPort = uint16(port)
			meta.NetWork = C.TCP
			meta.SpecialProxy = ""
			meta.SpecialRules = ""
			if policy, _ := ctx.Value(enginePolicyKey{}).(string); policy != "" {
				meta.SpecialProxy = policy
			}
			return h.dial(meta)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// 上游 ALPN 明确声明 http/1.1: 去掉"无 ALPN"这一明显指纹(贴近原生 http/1.1 客户端)。
			NextProtos: []string{"http/1.1"},
		},
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
	}
}

func (h *Handler) matchHTTPRule(req *http.Request) *compiledHTTPRule {
	if h == nil || req == nil || req.URL == nil {
		return nil
	}
	rawURL := req.URL.String()
	agent := req.Header.Get("User-Agent")
	for i := range h.httpRules {
		rule := &h.httpRules[i]
		switch rule.typ {
		case "url-regex":
			if rule.re != nil && rule.re.MatchString(rawURL) {
				return rule
			}
		case "user-agent":
			if rule.re != nil && rule.re.MatchString(agent) {
				return rule
			}
		}
	}
	return nil
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request, base *C.Metadata, tlsConn *tls.Conn) {
	// 客户端用我们的证书发出了请求 = 接受解密; 该 host 的后续静默关闭视为
	// 连接池正常回收, 不再计入钉扎信号(防误报)。
	recordHostServed(base.Host)
	start := time.Now()
	host := requestHost(r.Host)
	if host == "" && tlsConn != nil {
		host = normalizeDomain(tlsConn.ConnectionState().ServerName)
	}
	record := Record{
		Method:   r.Method,
		Host:     host,
		Path:     r.URL.RequestURI(),
		Proto:    r.Proto,
		ReqBytes: r.ContentLength,
	}
	if record.Path == "" {
		record.Path = r.URL.Path
	}
	// 请求头 + 请求体预览（截断，便于拦截记录查看完整信息）
	// 请求头 + 请求体预览(仅在记录采集窗口内, 降低常态开销)
	captureDetail := recordCaptureActive()
	if captureDetail {
		record.ReqHeaders = headerToMap(r.Header)
	}
	if captureDetail && r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if preview, err := io.ReadAll(io.LimitReader(r.Body, recordBodyPreviewLimit)); err == nil && len(preview) > 0 {
			// ★ 必须用 MultiReader 把已读部分拼回原始 body 再转发:
			//   之前直接 r.Body = bytes.NewReader(preview) 会把 >8KB 的请求体截断,
			//   但 Content-Length 仍是原值 → 上游收到残缺请求体返回 400
			//   (实证: 微博开屏广告 /v2/ad/preload 29KB POST -> 400 Bad Request)。
			original := r.Body
			r.Body = struct {
				io.Reader
				io.Closer
			}{Reader: io.MultiReader(bytes.NewReader(preview), original), Closer: original}
			record.ReqBody = string(preview)
		}
	}
	if host == "sub.store" && strings.HasPrefix(record.Path, "/api/") {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Headers", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
	}

	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		record.Error = "websocket is not supported by mitm"
		record.DurationMs = time.Since(start).Milliseconds()
		addRecord(record)
		http.Error(w, record.Error, http.StatusNotImplemented)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	// 把连接级 metadata 放进请求 context, 供上游 Transport 的 DialContext 复用(按请求取值)
	if base != nil {
		outReq = outReq.WithContext(context.WithValue(outReq.Context(), baseMetaKey{}, base))
	}
	reqPolicy := ""
	scheme := "https"
	if base != nil && base.DstPort == 80 {
		scheme = "http"
	}
	record.Scheme = scheme
	outReq.URL.Scheme = scheme
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	if outReq.Host == "" {
		outReq.Host = outReq.URL.Host
	}
	if rule := h.matchHTTPRule(outReq); rule != nil {
		policy := strings.TrimSpace(rule.policy)
		upper := strings.ToUpper(policy)
		if strings.HasPrefix(upper, "REJECT") {
			record.Status = http.StatusForbidden
			record.Error = "blocked by module rule"
			record.DurationMs = time.Since(start).Milliseconds()
			addRecord(record)
			http.Error(w, "blocked by module rule", http.StatusForbidden)
			return
		}
		if policy != "" {
			reqPolicy = policy
			outReq = outReq.WithContext(context.WithValue(outReq.Context(), enginePolicyKey{}, policy))
		}
	}
	removeHopByHop(outReq.Header)
	if h.needsPlainBody(outReq) {
		outReq.Header.Set("Accept-Encoding", "identity")
	}
	local := h.applyRequestScripts(outReq)
	if local == nil {
		local = h.applyRequestRewrites(outReq)
	}
	if local != nil {
		// Sub-Store 官方前端默认不携带后端地址，补上 api 参数，避免前端去请求已离线的 Vercel 后端
		if host == "sub.store" && local.location == "https://sub-store.vercel.app/" {
			local.location = "https://sub-store.vercel.app/?api=https://sub.store"
		}
		for key, value := range local.headers {
			w.Header().Set(key, value)
		}
		if local.location != "" {
			w.Header().Set("Location", local.location)
		}
		w.WriteHeader(local.status)
		if len(local.body) > 0 {
			_, _ = w.Write(local.body)
		}
		record.Status = local.status
		record.Location = local.location
		if captureDetail {
			record.RespHeaders = local.headers
			if len(local.body) > 0 && len(local.body) <= 16384 {
				record.RespPreview = string(local.body)
			}
		}
		if record.Location == "" {
			record.Location = local.headers["Location"]
		}
		if record.Location == "" {
			record.Location = local.headers["location"]
		}
		record.RespBytes = int64(len(local.body))
		record.DurationMs = time.Since(start).Milliseconds()
		addRecord(record)
		return
	}

	// ★ 防御: 任何上游改写异常都可能让 scheme 变空, 这里兜底并留证(Warn 级可见)
	if outReq.URL == nil || outReq.URL.Scheme == "" {
		log.Warnln("[MITM] empty scheme before roundtrip: host=%q path=%q proto=%q origURL=%q", host, record.Path, r.Proto, r.URL.String())
		if outReq.URL == nil {
			outReq.URL = &url.URL{}
		}
		outReq.URL.Scheme = scheme
		if outReq.URL.Host == "" {
			outReq.URL.Host = r.Host
		}
	}
	resp, err := h.transportFor(reqPolicy).RoundTrip(outReq)
	if err == nil && resp != nil {
		if host == "sub.store" && resp.Header.Get("Location") == "https://sub-store.vercel.app/" {
			resp.Header.Set("Location", "https://sub-store.vercel.app/?api=https://sub.store")
		}
		record.Location = resp.Header.Get("Location")
	}
	if err != nil {
		record.Error = err.Error()
		record.DurationMs = time.Since(start).Milliseconds()
		addRecord(record)
		http.Error(w, "mitm upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	h.applyResponseScripts(resp)
	h.applyResponseRewrites(resp)
	removeHopByHop(resp.Header)
	// 响应头 + 响应体预览(仅采集窗口内), 用 MultiReader 恢复以便 io.Copy 读完整内容
	if captureDetail {
		record.RespHeaders = headerToMap(resp.Header)
	}
	if captureDetail && resp.Body != nil {
		enc := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
		maxBody := int64(h.cfg.MaxBodySize)
		if maxBody <= 0 {
			maxBody = 1 << 20
		}
		if enc != "" && (resp.ContentLength < 0 || resp.ContentLength <= maxBody) {
			// 采集窗口内: 缓冲完整压缩体, 解压后存明文预览(排查 gzip 接口), 再把原始压缩体放回继续转发
			raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
			if rerr == nil && int64(len(raw)) <= maxBody {
				plain := decompressBody(raw, enc)
				preview := plain
				if len(preview) > recordBodyPreviewLimit {
					preview = preview[:recordBodyPreviewLimit]
				}
				if len(preview) > 0 {
					record.RespPreview = string(preview)
				}
				resp.Body = io.NopCloser(bytes.NewReader(raw))
			} else {
				resp.Body = struct {
					io.Reader
					io.Closer
				}{Reader: io.MultiReader(bytes.NewReader(raw), resp.Body), Closer: resp.Body}
			}
		} else if preview, err := io.ReadAll(io.LimitReader(resp.Body, recordBodyPreviewLimit)); err == nil && len(preview) > 0 {
			record.RespPreview = string(preview)
			resp.Body = struct {
				io.Reader
				io.Closer
			}{Reader: io.MultiReader(bytes.NewReader(preview), resp.Body), Closer: resp.Body}
		}
	}
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	written, copyErr := io.Copy(w, resp.Body)

	record.Status = resp.StatusCode
	record.RespBytes = written
	record.DurationMs = time.Since(start).Milliseconds()
	if copyErr != nil {
		record.Error = copyErr.Error()
	}
	addRecord(record)
}

// bodyLimitForResponse 按 Content-Type 分档收窄响应体缓存上限(对齐 ProjectClash 的分档):
// 文本类用配置上限, 二进制(图片/音视频/字体等)最多缓存 64KiB, 超出按流式原样透传。
func (h *Handler) bodyLimitForResponse(resp *http.Response) int64 {
	limit := h.bodyLimit()
	if resp == nil {
		return limit
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") ||
		strings.Contains(ct, "javascript") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "x-www-form-urlencoded") {
		return limit
	}
	if limit > binaryBodyLimit {
		return binaryBodyLimit
	}
	return limit
}

func (h *Handler) bodyLimit() int64 {
	if h.cfg != nil && h.cfg.MaxBodySize > 0 {
		return int64(h.cfg.MaxBodySize)
	}
	return 1 << 20
}

// needsPlainBody reports whether a response script targets this URL (so we must avoid a compressed body).
func (h *Handler) needsPlainBody(req *http.Request) bool {
	if h == nil || req == nil || req.URL == nil {
		return false
	}
	full := req.URL.String()
	for _, script := range h.scripts {
		if script.phase != "http-response" {
			continue
		}
		if rewriteMatches(script.pattern, full) {
			return true
		}
	}
	return false
}

func (h *Handler) applyRequestScripts(req *http.Request) *localResponse {
	for _, script := range h.scripts {
		if script.phase != "http-request" {
			continue
		}
		if !rewriteMatches(script.pattern, req.URL.String()) {
			continue
		}
		var body []byte
		if req.Body != nil {
			limit := h.bodyLimit()
			data, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
			if err != nil {
				continue
			}
			if int64(len(data)) > limit {
				req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), req.Body))
				continue
			}
			body = data
			req.Body = io.NopCloser(bytes.NewReader(data))
		}
		result, err := runScript(script, req, nil, body)
		if err != nil {
			log.Debugln("[MITM] request script %s failed: %v", script.pattern, err)
			continue
		}
		log.Warnln("[MITM] request script %q matched url=%s", script.pattern, req.URL.String())
		if result.statusSet || (result.bodySet && result.url == "" && result.method == "") {
			status := result.status
			if status <= 0 {
				status = http.StatusOK
			}
			location := ""
			if status >= 300 && status < 400 {
				location = result.url
			}
			return &localResponse{status: status, location: location, body: result.body, headers: result.headers}
		}
		applyScriptRequest(result, req)
	}
	return nil
}

func (h *Handler) applyResponseScripts(resp *http.Response) {
	requestURL := ""
	if resp.Request != nil {
		requestURL = resp.Request.URL.String()
	}
	if requestURL == "" {
		return
	}
	for _, script := range h.scripts {
		if script.phase != "http-response" {
			continue
		}
		if !rewriteMatches(script.pattern, requestURL) {
			continue
		}
		limit := h.bodyLimitForResponse(resp)
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			continue
		}
		if int64(len(data)) > limit {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{Reader: io.MultiReader(bytes.NewReader(data), resp.Body), Closer: resp.Body}
			continue
		}
		original := resp.Body
		resp.Body = struct {
			io.Reader
			io.Closer
		}{Reader: bytes.NewReader(data), Closer: original}
		scriptBody := decompressBody(data, resp.Header.Get("Content-Encoding"))
		result, err := runScript(script, resp.Request, resp, scriptBody)
		if err != nil {
			log.Debugln("[MITM] response script %s failed: %v", script.pattern, err)
			continue
		}
		log.Warnln("[MITM] response script %q matched url=%s status=%d bodySet=%v", script.pattern, requestURL, result.status, result.bodySet)
		applyScriptResponse(result, resp)
	}
}

func (h *Handler) applyRequestRewrites(req *http.Request) *localResponse {
	localScan := h.localsGate.newScan()
	for i, local := range h.locals {
		if !localScan.allows(req.URL.String(), i) {
			continue
		}
		re := cachedRegex(local.pattern)
		if re == nil || !re.MatchString(req.URL.String()) {
			continue
		}
		status := local.status
		if status <= 0 {
			status = http.StatusOK
		}
		return &localResponse{status: status, body: []byte(local.data), headers: local.headers}
	}
	hasBody := false
	rewriteScan := h.rewritesGate.newScan()
	for i, rewrite := range h.rewrites {
		// "body" phase 的 pattern 匹配的是响应体数据(非 URL), 且此处置位 hasBody 无条件——免 gate
		if rewrite.phase != "body" && !rewriteScan.allows(req.URL.String(), i) {
			continue
		}
		switch rewrite.phase {
		case "url":
			full := req.URL.String()
			re := cachedRegex(rewrite.pattern)
			if re != nil && re.MatchString(full) {
				replaced := expandLocation(re, rewrite.target, full)
				parsed, err := url.Parse(replaced)
				// ★ 只接受绝对 http/https URL: 只替换成相对路径或非法串会让 req.URL.Scheme 变空,
				//   随后 RoundTrip 报 `unsupported protocol scheme ""`, 请求直接失败。
				if err == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") {
					req.URL = parsed
					req.Host = parsed.Host
				} else {
					log.Warnln("[MITM] skip invalid url rewrite: pattern=%q target=%q result=%q", rewrite.pattern, rewrite.target, replaced)
				}
			}
		case "header":
			if rewrite.pattern == "" || rewriteMatches(rewrite.pattern, req.URL.String()) {
				applyHeaderAction(req.Header, rewrite.target)
			}
		case "request-header":
			if rewriteMatches(rewrite.pattern, req.URL.String()) {
				applyHeaderRule(req.Header, rewrite)
			}
		case "request-body":
			if rewriteMatches(rewrite.pattern, req.URL.String()) {
				applyRequestBody(req, rewrite)
			}
		case "body":
			hasBody = true
		case "reject":
			re := cachedRegex(rewrite.pattern)
			if re != nil && re.MatchString(req.URL.String()) {
				// ★ target 携带模块声明的状态码(reject-200 / reject(404) / reject-img):
				//   2xx 用空 body(模块用它"清空"广告接口), 其他用 403 + 提示文本。
				status := http.StatusForbidden
				if code, err := strconv.Atoi(strings.TrimSpace(rewrite.target)); err == nil && code >= 200 && code <= 599 {
					status = code
				}
				var body []byte
				if status >= 300 {
					body = []byte("Blocked by module")
				}
				// ★ QX/Loon reject 变体(200 系空载体, fmz200 rewrite.snippet 等模块大量使用):
				//   reject-dict → {} ; reject-array → [] ; reject-img → 1px gif ; Loon reject_dict(N) 同此。
				//   官方语义均为 200 系应答让 App 视为"空数据"而非报错;
				//   未显式指定状态码(target 为空)时默认 200, 显式指定(如 reject_dict(404))保持不变。
				flagLower := strings.ToLower(rewrite.flag)
				if strings.Contains(flagLower, "dict") || strings.Contains(flagLower, "array") || strings.Contains(flagLower, "img") {
					if status == http.StatusForbidden && strings.TrimSpace(rewrite.target) == "" {
						status = http.StatusOK
					}
					switch {
					case strings.Contains(flagLower, "dict"):
						return &localResponse{status: status, body: []byte("{}"), headers: map[string]string{"Content-Type": "application/json; charset=utf-8"}}
					case strings.Contains(flagLower, "array"):
						return &localResponse{status: status, body: []byte("[]"), headers: map[string]string{"Content-Type": "application/json; charset=utf-8"}}
					default:
						return &localResponse{status: status, body: mitmRejectGif, headers: map[string]string{"Content-Type": "image/gif"}}
					}
				}
				return &localResponse{status: status, body: body}
			}
		case "redirect":
			re := cachedRegex(rewrite.pattern)
			full := req.URL.String()
			// 鸿蒙等客户端会把 pfurl/url 等参数百分号编码, 直连匹配失败时用解码后的 URL 再试一次
			matchStr := full
			if re != nil && !re.MatchString(matchStr) {
				if dec, derr := url.PathUnescape(matchStr); derr == nil && dec != matchStr && re.MatchString(dec) {
					matchStr = dec
				}
			}
			if re != nil && re.MatchString(matchStr) {
				status := http.StatusFound
				if rewrite.flag == "307" {
					status = http.StatusTemporaryRedirect
				}
				location := rewrite.target
				if strings.Contains(location, "$") {
					location = expandLocation(re, location, matchStr)
				}
				// 捕获到整个 URL 被百分号编码的情况(如 pfurl=https%3A%2F%2F...), 解码后再跳转, 否则 WebView 当相对路径
				lowLoc := strings.ToLower(location)
				if strings.HasPrefix(lowLoc, "http%3a") || strings.HasPrefix(lowLoc, "https%3a") {
					if decLoc, decErr := url.PathUnescape(location); decErr == nil {
						location = decLoc
					}
				}
				return &localResponse{status: status, location: location}
			}
		}
	}
	h.applyRequestJq(req)
	if hasBody {
		// 保证响应体可被正则处理(避免 gzip 压缩体)
		req.Header.Set("Accept-Encoding", "identity")
	}
	return nil
}

func (h *Handler) applyRequestJq(req *http.Request) {
	if h == nil || req == nil || req.URL == nil || len(h.jqRules) == 0 {
		return
	}
	requestURL := req.URL.String()
	matched := false
	jqScan := h.jqGate.newScan()
	for i, rule := range h.jqRules {
		if rule.phase == "http-request-jq" {
			if !jqScan.allows(requestURL, i) {
				continue
			}
			if rewriteMatches(rule.pattern, requestURL) {
				matched = true
				break
			}
		}
	}
	if !matched || req.Body == nil {
		return
	}
	data, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return
	}
	data = h.applyJqRewrites(data, requestURL, "http-request-jq")
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
}

func (h *Handler) applyResponseRewrites(resp *http.Response) {
	hasBody := false
	respURL := requestURLOf(resp)
	respScan := h.rewritesGate.newScan()
	for i, rewrite := range h.rewrites {
		switch rewrite.phase {
		case "header":
			if !respScan.allows(respURL, i) {
				continue
			}
			if rewrite.pattern == "" || rewriteMatches(rewrite.pattern, requestURLOf(resp)) {
				applyHeaderAction(resp.Header, rewrite.target)
			}
		case "response-header":
			if !respScan.allows(respURL, i) {
				continue
			}
			if rewriteMatches(rewrite.pattern, requestURLOf(resp)) {
				applyHeaderRule(resp.Header, rewrite)
			}
		case "body":
			hasBody = true
		case "response-body":
			hasBody = true
		}
	}
	requestURL := ""
	if resp.Request != nil {
		requestURL = resp.Request.URL.String()
	}
	hasJq := false
	if requestURL != "" {
		jqScan := h.jqGate.newScan()
		for i, rule := range h.jqRules {
			if rule.phase == "http-response-jq" {
				if !jqScan.allows(requestURL, i) {
					continue
				}
				re := cachedRegex(rule.pattern)
				if re != nil && re.MatchString(requestURL) {
					hasJq = true
					break
				}
			}
		}
	}
	if !hasBody && !hasJq {
		return
	}
	limit := int64(h.cfg.MaxBodySize)
	if limit <= 0 {
		limit = 1 << 20
	}
	if resp.ContentLength > limit {
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return
	}
	data = decompressBody(data, resp.Header.Get("Content-Encoding"))
	if hasJq {
		data = h.applyJqRewrites(data, requestURL, "http-response-jq")
	}
	for i, rewrite := range h.rewrites {
		if rewrite.phase == "response-body" {
			if requestURL != "" && respScan.allows(requestURL, i) && rewriteMatches(rewrite.pattern, requestURL) && rewrite.search != "" {
				if re := cachedRegex(rewrite.search); re != nil {
					data = re.ReplaceAll(data, []byte(rewrite.target))
				}
			}
			continue
		}
		if rewrite.phase != "body" {
			continue
		}
		re := cachedRegex(rewrite.pattern)
		if re != nil {
			data = re.ReplaceAll(data, []byte(rewrite.target))
		}
	}
	original := resp.Body
	resp.Body = struct {
		io.Reader
		io.Closer
	}{Reader: bytes.NewReader(data), Closer: original}
	resp.ContentLength = int64(len(data))
	resp.Header.Del("Content-Length")
	resp.Header.Del("Content-Encoding")
}

func (h *Handler) applyJqRewrites(data []byte, requestURL string, phase string) []byte {
	var input interface{}
	if err := json.Unmarshal(data, &input); err != nil {
		return data
	}
	current := input
	jqScan := h.jqGate.newScan()
	for i, rule := range h.jqRules {
		if rule.phase != phase {
			continue
		}
		if !jqScan.allows(requestURL, i) {
			continue
		}
		re := cachedRegex(rule.pattern)
		if re == nil || !re.MatchString(requestURL) {
			continue
		}
		query := cachedJq(rule.expr)
		if query == nil {
			continue
		}
		iter := query.Run(current)
		result, ok := iter.Next()
		if !ok {
			continue
		}
		if err, isError := result.(error); isError {
			log.Debugln("[MITM] jq %q failed: %v", rule.phase, err)
			continue
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			continue
		}
		var next interface{}
		if err := json.Unmarshal(encoded, &next); err != nil {
			continue
		}
		current = next
		data = encoded
	}
	return data
}

func applyHeaderAction(header http.Header, target string) {
	index := strings.IndexByte(target, ' ')
	if index <= 0 {
		return
	}
	action := strings.ToLower(strings.TrimSpace(target[:index]))
	rest := strings.TrimSpace(target[index+1:])
	switch action {
	case "header-add":
		name, value := splitHeader(rest)
		if name != "" {
			header.Add(name, value)
		}
	case "header-del", "header-delete", "header-remove":
		header.Del(rest)
	case "header-replace":
		name, value := splitHeader(rest)
		if name != "" {
			header.Set(name, value)
		}
	}
}

func rewriteMatches(pattern string, value string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return true
	}
	// 条件组合: ! 取反, || 任一匹配, && 全部匹配
	if strings.HasPrefix(p, "!") {
		return !rewriteMatches(strings.TrimSpace(p[1:]), value)
	}
	if strings.Contains(p, "||") {
		for _, part := range strings.Split(p, "||") {
			if rewriteMatches(part, value) {
				return true
			}
		}
		return false
	}
	if strings.Contains(p, "&&") {
		for _, part := range strings.Split(p, "&&") {
			if !rewriteMatches(part, value) {
				return false
			}
		}
		return true
	}
	re := cachedRegex(p)
	return re != nil && re.MatchString(value)
}

func requestURLOf(resp *http.Response) string {
	if resp != nil && resp.Request != nil && resp.Request.URL != nil {
		return resp.Request.URL.String()
	}
	return ""
}

func applyHeaderRule(header http.Header, rule compiledRewrite) {
	name := strings.TrimSpace(rule.name)
	if name == "" {
		return
	}
	switch strings.ToLower(strings.TrimSpace(rule.target)) {
	case "add", "header-add":
		header.Add(name, rule.value)
	case "del", "delete", "remove", "header-del":
		header.Del(name)
	default:
		header.Set(name, rule.value)
	}
}

func applyRequestBody(req *http.Request, rule compiledRewrite) {
	if req == nil || req.Body == nil || strings.TrimSpace(rule.search) == "" {
		return
	}
	data, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return
	}
	re := cachedRegex(rule.search)
	if re == nil {
		return
	}
	data = re.ReplaceAll(data, []byte(rule.target))
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
}

func splitHeader(text string) (string, string) {
	index := strings.IndexByte(text, ':')
	if index <= 0 {
		return strings.TrimSpace(text), ""
	}
	return strings.TrimSpace(text[:index]), strings.TrimSpace(text[index+1:])
}

func requestHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return normalizeDomain(h)
	}
	return normalizeDomain(strings.Trim(host, "[]"))
}

func removeHopByHop(header http.Header) {
	for _, key := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(key)
	}
}

func copyHeader(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

// headerToMap 把请求/响应头转成首值 map（用于拦截记录展示）。
func headerToMap(header http.Header) map[string]string {
	if len(header) == 0 {
		return nil
	}
	out := make(map[string]string, len(header))
	for key, values := range header {
		if len(values) > 0 {
			out[key] = values[0]
		}
	}
	return out
}

const recordBodyPreviewLimit = 64 * 1024

type singleConnListener struct {
	conn   net.Conn
	done   bool
	closed chan struct{}
	once   sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{conn: conn, closed: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.done {
		// http.Server.Serve 收到 Accept 错误后会立即返回, 而每连接的处理在独立
		// goroutine 中异步进行。若此处直接返回错误, Serve 提前退出会让上层
		// (tunnel.handleTCPConn) 的 defer 关闭底层连接, 打断仍在处理中的请求
		// (表现为 HTTP/1.1 客户端收到 EOF 无响应)。故阻塞到该连接真正关闭。
		<-l.closed
		return nil, net.ErrClosed
	}
	l.done = true
	return l.conn, nil
}

func (l *singleConnListener) notifyClosed() {
	l.once.Do(func() { close(l.closed) })
}

func (l *singleConnListener) Close() error {
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

// ClearCaches 释放 MITM 正则/JQ 编译缓存, 供内存压力/手动 Trim 时调用。
func ClearCaches() int {
	n := 0
	mitmRegexCache.Range(func(key, _ any) bool {
		mitmRegexCache.Delete(key)
		n++
		return true
	})
	mitmJqCache.Range(func(key, _ any) bool {
		mitmJqCache.Delete(key)
		n++
		return true
	})
	return n
}
