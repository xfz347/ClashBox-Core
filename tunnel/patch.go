package tunnel

import (
	C "github.com/metacubex/mihomo/constant"
)

// DefaultDialFailureNotify: 出站 dial 最终失败(重试耗尽)时被调用,
// 由模块层注册, 用于向 UI 上报失败请求及其原因(FlClash 同款 fork hook)。
// 仅在 dial 失败时触发一次; 嗅探/规则解析/准入拒绝等未到达出站的失败不通知。
var DefaultDialFailureNotify func(metadata *C.Metadata, rule C.Rule, proxy C.Proxy, err error)

// notifyDialFailure: 安全触发 hook(nil 安全, 供 tunnel 内部调用)
func notifyDialFailure(metadata *C.Metadata, rule C.Rule, proxy C.Proxy, err error) {
	if DefaultDialFailureNotify != nil {
		DefaultDialFailureNotify(metadata, rule, proxy, err)
	}
}
