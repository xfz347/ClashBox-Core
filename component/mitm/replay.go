package mitm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

// ReplayResult 重放一条已记录请求后的上游响应快照。
type ReplayResult struct {
	Status      int               `json:"status"`
	DurationMs  int64             `json:"durationMs"`
	RespHeaders map[string]string `json:"respHeaders,omitempty"`
	RespBody    string            `json:"respBody,omitempty"`
	Error       string            `json:"error"`
}

// replayBodyLimit 重放响应体回传上限(64KB), 防止大响应撑爆 API 回包。
const replayBodyLimit = 64 << 10

// Replay 按 (time,host,path) 重放一条已记录的 MITM 请求:
// 用 MITM 上游 Transport(走 mihomo 路由出站)重发, 应用模块 HTTP 规则(PROXY 映射/REJECT),
// 返回上游原始响应快照(不经过模块脚本/重写改写, 便于对比模块效果)。
// 注意: 请求体仅重放采集窗口内缓存的部分(上限 4KB), 超长 POST 无法完整还原。
func (h *Handler) Replay(ts int64, host, path, scheme string) ReplayResult {
	start := time.Now()
	result := ReplayResult{}
	record, ok := RecordDetail(ts, host, path)
	if !ok {
		result.Error = "record not found"
		return result
	}
	if scheme == "" {
		if record.Scheme != "" {
			scheme = record.Scheme
		} else {
			scheme = "https"
		}
	}
	target := scheme + "://" + record.Host + record.Path
	var bodyReader io.Reader
	if record.ReqBody != "" && record.Method != http.MethodGet && record.Method != http.MethodHead {
		bodyReader = strings.NewReader(record.ReqBody)
	}
	req, err := http.NewRequest(record.Method, target, bodyReader)
	if err != nil {
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	req.Host = record.Host
	for k, v := range record.ReqHeaders {
		req.Header.Set(k, v)
	}
	removeHopByHop(req.Header)
	policy := ""
	if rule := h.matchHTTPRule(req); rule != nil {
		policy = strings.TrimSpace(rule.policy)
		upper := strings.ToUpper(policy)
		if strings.HasPrefix(upper, "REJECT") {
			result.Status = http.StatusForbidden
			result.Error = "blocked by module rule"
			result.DurationMs = time.Since(start).Milliseconds()
			return result
		}
		if policy != "" {
			req = req.WithContext(context.WithValue(req.Context(), enginePolicyKey{}, policy))
		}
	}
	resp, err := h.transportFor(policy).RoundTrip(req)
	if err != nil {
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	defer resp.Body.Close()
	removeHopByHop(resp.Header)
	result.Status = resp.StatusCode
	result.RespHeaders = headerToMap(resp.Header)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, replayBodyLimit))
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" {
		if plain := decompressBody(body, enc); len(plain) > 0 {
			body = plain
		}
	}
	result.RespBody = string(body)
	result.DurationMs = time.Since(start).Milliseconds()
	return result
}
