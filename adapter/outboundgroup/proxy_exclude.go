package outboundgroup

import (
	"strings"
	"sync"
	"sync/atomic"
)

// 节点排除表(代理页"排除节点"功能):
// 用户在 UI 排除某节点后, urltest/smart/fallback 等自动组不再把该节点纳入候选,
// GetProxies 统一过滤; 排除表全量由宿主(ArkTS)经 RPC SetProxyExcludes 推送。
// 语义: 全局排除——在任一组排除节点名后, 所有组的同名节点均被过滤(用户期望
// "排除香港01后核心不再选香港01", 而非仅所操作的组生效)。
var (
	proxyExcludes   sync.Map // key: "group|name" -> struct{}
	proxyExcludeVer atomic.Uint64
	excludedNames   sync.Map // 全局排除节点名集合(name -> struct{}), 由排除表派生
)

// SetProxyExcludes 全量替换排除表, 返回新版本号(供 GetProxies 缓存失效判断)。
func SetProxyExcludes(keys []string) uint64 {
	proxyExcludes.Range(func(k, v any) bool {
		proxyExcludes.Delete(k)
		return true
	})
	excludedNames.Range(func(k, v any) bool {
		excludedNames.Delete(k)
		return true
	})
	for _, k := range keys {
		proxyExcludes.Store(k, struct{}{})
		if i := strings.IndexByte(k, '|'); i >= 0 {
			excludedNames.Store(k[i+1:], struct{}{})
		} else {
			excludedNames.Store(k, struct{}{})
		}
	}
	return proxyExcludeVer.Add(1)
}

// ProxyExcludeVersion 返回排除表当前版本。
func ProxyExcludeVersion() uint64 {
	return proxyExcludeVer.Load()
}

// IsProxyExcluded 判断组内节点是否被排除(精确 "group|name" 匹配)。
func IsProxyExcluded(group, name string) bool {
	_, ok := proxyExcludes.Load(group + "|" + name)
	return ok
}

// IsNodeExcluded 判断节点名是否被任一组排除(全局排除语义)。
func IsNodeExcluded(name string) bool {
	_, ok := excludedNames.Load(name)
	return ok
}

// ProxyExcludeCount 返回排除条目数(0 时 GetProxies 跳过过滤热路径)。
func ProxyExcludeCount() int {
	n := 0
	proxyExcludes.Range(func(k, v any) bool {
		n++
		return true
	})
	return n
}
