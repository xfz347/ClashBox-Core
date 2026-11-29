package tunnel

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

// ★ REJECT 本地化拦截页(ProjectClash 同款裁剪版): REJECT 出站的 HTTP(80) 流量
//   不再空关闭, 而是按 Accept-Language 回应本地化 403 页, 让用户明确看到"已被拦截"。
//   仅 80 端口且请求头以 HTTP 方法开头时介入, 其余流量走原 REJECT 逻辑不受影响。

type rejectPageCopy struct {
	lang, title, line string
}

var (
	rejectPageEnglish = rejectPageCopy{"en", "Blocked", "This page was blocked on this device."}
	rejectPageHans    = rejectPageCopy{"zh-Hans", "已拦截", "这个网页在这台设备上被拦截了。"}
	rejectPageHant    = rejectPageCopy{"zh-Hant", "已攔截", "這個網頁在這個裝置上被攔截了。"}
)

func (c rejectPageCopy) response() []byte {
	body := "<!doctype html><html lang=\"" + c.lang + "\"><head><meta charset=\"utf-8\">" +
		"<meta name=\"viewport\" content=\"width=device-width\"><title>" + c.title + "</title></head>" +
		"<body style=\"font-family:-apple-system,sans-serif;margin:3em auto;max-width:32em;padding:0 1em\">" +
		"<h1>" + c.title + "</h1><p>" + c.line + "</p></body></html>"
	return []byte("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Language: " + c.lang +
		"\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
}

var (
	rejectPagesOnce  sync.Once
	rejectPagesBuilt map[string][]byte
)

func rejectPages() map[string][]byte {
	rejectPagesOnce.Do(func() {
		rejectPagesBuilt = map[string][]byte{
			rejectPageEnglish.lang: rejectPageEnglish.response(),
			rejectPageHans.lang:    rejectPageHans.response(),
			rejectPageHant.lang:    rejectPageHant.response(),
		}
	})
	return rejectPagesBuilt
}

func rejectPageLanguage(acceptLanguage string) string {
	type tag struct {
		name string
		q    float64
	}
	var tags []tag
	for _, part := range strings.Split(acceptLanguage, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if value, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				q = parsed
			}
		}
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" && q > 0 {
			tags = append(tags, tag{name, q})
		}
	}
	// 稳定排序: q 值降序, 同 q 保持出现顺序
	for i := 1; i < len(tags); i++ {
		for j := i; j > 0 && tags[j].q > tags[j-1].q; j-- {
			tags[j], tags[j-1] = tags[j-1], tags[j]
		}
	}
	for _, t := range tags {
		subtags := strings.Split(t.name, "-")
		switch subtags[0] {
		case "zh":
			for _, subtag := range subtags[1:] {
				switch subtag {
				case "hant", "tw", "hk", "mo":
					return rejectPageHant.lang
				case "hans":
					return rejectPageHans.lang
				}
			}
			return rejectPageHans.lang
		case "en":
			return rejectPageEnglish.lang
		}
	}
	return rejectPageEnglish.lang
}

const (
	rejectPageHeadersWait = 200 * time.Millisecond
	rejectPageHeadLimit   = 4096
	rejectPageLinger      = 500 * time.Millisecond
	rejectPageLingerBytes = 64 << 10
)

func acceptLanguageOf(head []byte) string {
	if end := bytes.Index(head, []byte("\r\n\r\n")); end >= 0 {
		head = head[:end]
	}
	for _, line := range bytes.Split(head, []byte("\r\n"))[1:] {
		name, value, found := bytes.Cut(line, []byte(":"))
		if found && strings.EqualFold(string(bytes.TrimSpace(name)), "accept-language") {
			return string(bytes.TrimSpace(value))
		}
	}
	return ""
}

// isHTTPHead: 请求头以 HTTP 方法开头才算 HTTP 流量(端口 80 已先行判定)
func isHTTPHead(head []byte) bool {
	for _, method := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "} {
		if bytes.HasPrefix(head, []byte(method)) {
			return true
		}
	}
	return false
}

// isRejectConn: 出站链路含 REJECT(精确名匹配, REJECT-DROP 不算——drop 语义为静默挂起)
func isRejectConn(conn C.Conn) bool {
	for _, chain := range conn.Chains() {
		if chain == "REJECT" {
			return true
		}
	}
	return false
}

// answerRejectWithPage: 探测 REJECT 连接的 HTTP 请求头, 命中则回本地化 403 拦截页。
// 返回 false 表示非 HTTP 流量, 调用方继续走原 REJECT 逻辑。
func answerRejectWithPage(conn *N.BufferedConn, peek *sync.Mutex) bool {
	peek.Lock()
	defer peek.Unlock()
	_ = conn.SetReadDeadline(time.Now().Add(rejectPageHeadersWait))
	head, _ := conn.Peek(conn.Buffered())
	for !bytes.Contains(head, []byte("\r\n\r\n")) && conn.Buffered() < rejectPageHeadLimit {
		if _, err := conn.Peek(conn.Buffered() + 1); err != nil {
			break
		}
		head, _ = conn.Peek(conn.Buffered())
	}
	_ = conn.SetReadDeadline(time.Time{})
	if !isHTTPHead(head) {
		return false
	}
	page := rejectPages()[rejectPageLanguage(acceptLanguageOf(head))]
	_, _ = conn.Discard(conn.Buffered())
	_, _ = conn.Write(page)
	// linger: 短暂丢弃客户端后续数据, 避免页面对端过早 RST
	_ = conn.SetReadDeadline(time.Now().Add(rejectPageLinger))
	_, _ = io.CopyN(io.Discard, conn, rejectPageLingerBytes)
	_ = conn.SetReadDeadline(time.Time{})
	return true
}
