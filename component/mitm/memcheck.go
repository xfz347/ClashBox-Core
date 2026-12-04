package mitm

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

// 脚本执行内存准入(对齐 ProjectClash 的模块内存阶梯):
// 可用内存过低时直接跳过脚本执行(请求/响应按原样透传), 而不是在 OOM 边缘
// 继续起脚本运行时。
//
// - floor: 低于它时按脚本体量估算本次执行成本, 不够就跳过
// - relief: 高于它才恢复正常执行
// - hold: 触发后 30s 内保持跳过, 避免内存抖动导致脚本反复启停
const (
	scriptMemoryFloorBytes  = 96 * 1024 * 1024
	scriptMemoryReliefBytes = 128 * 1024 * 1024
	scriptBaseCostBytes     = 8 * 1024 * 1024
	scriptCostFactor        = 4
	scriptMemoryHoldSeconds = 30
)

var (
	lastSkipLogAt atomic.Int64
	skippedTotal  atomic.Int64
	// lowMemoryUntil: 触发阶梯后保持跳过的截止时间(unix 秒)
	lowMemoryUntil atomic.Int64
)

// scriptMemoryAvailable 读取 MemAvailable(字节)。
func scriptMemoryAvailable() (uint64, bool) {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}

// MemAvailMB 诊断用: 返回当前系统 MemAvailable(MB), 读不到返回 -1。
func MemAvailMB() int64 {
	avail, ok := scriptMemoryAvailable()
	if !ok {
		return -1
	}
	return int64(avail / (1024 * 1024))
}

// scriptShouldSkip 按"可用内存 + 脚本体量 + 滞回"判断是否跳过脚本。
func scriptShouldSkip(pattern string, scriptBytes int) bool {
	now := time.Now().Unix()
	if lowMemoryUntil.Load() > now {
		skippedTotal.Add(1)
		return true
	}
	avail, ok := scriptMemoryAvailable()
	if !ok {
		return false
	}
	// 内存充足时直接放行
	if avail >= scriptMemoryReliefBytes {
		return false
	}
	cost := uint64(scriptBaseCostBytes)
	if scriptBytes > 0 {
		cost += uint64(scriptBytes) * scriptCostFactor
	}
	if avail > scriptMemoryFloorBytes+cost {
		return false
	}
	lowMemoryUntil.Store(now + scriptMemoryHoldSeconds)
	n := skippedTotal.Add(1)
	nowUnix := time.Now().Unix()
	last := lastSkipLogAt.Load()
	if nowUnix-last >= 30 && lastSkipLogAt.CompareAndSwap(last, nowUnix) {
		log.Warnln("[MITM] scripts skipped for low memory: %s available, script=%dB, %d skipped so far (pattern %s)",
			formatMiB(avail), scriptBytes, n, pattern)
	}
	return true
}

// 引擎级低内存自保(对齐 ProjectClash engineStopped 档):
// MemAvailable 跌破 engineFloor 时, 新会话一律按普通隧道转发(relay untouched,
// 不解密), 握手/脚本/rewrite 全停; 回升到 engineRelief 才恢复解密。
// 阶梯关系: scriptFloor(96M) > engineRelief(96M) == engineFloor 之上先丢脚本,
// engineFloor(64M) 之下连解密本身都停(每会话 leaf 证书/h2 状态机也是内存)。
const (
	engineMemoryFloorBytes  = 64 * 1024 * 1024
	engineMemoryReliefBytes = 96 * 1024 * 1024
	engineHoldSeconds       = 60
	engineProbeEverySeconds = 5
)

var (
	engineRelayUntil atomic.Int64
	engineProbeAt    atomic.Int64
	engineStopped    atomic.Bool
	relayedTotal     atomic.Int64
)

// EngineShouldRelay 报告引擎是否应停机直通(新会话不解密)。
// 5s 节流采样 + 滞回(floor 触发 / relief 恢复 / hold 内保持)。
func EngineShouldRelay() bool {
	now := time.Now().Unix()
	if engineRelayUntil.Load() > now {
		relayedTotal.Add(1)
		return true
	}
	last := engineProbeAt.Load()
	if now-last < engineProbeEverySeconds || !engineProbeAt.CompareAndSwap(last, now) {
		return engineStopped.Load()
	}
	avail, ok := scriptMemoryAvailable()
	if !ok {
		return false
	}
	if avail <= engineMemoryFloorBytes {
		engineStopped.Store(true)
		engineRelayUntil.Store(now + engineHoldSeconds)
		log.Warnln("[MITM] engine stopped (low memory %s): 新会话按普通隧道直通不解密", formatMiB(avail))
		relayedTotal.Add(1)
		return true
	}
	if avail < engineMemoryReliefBytes && engineStopped.Load() {
		// 恢复区滞回: 未回升到 relief 前保持停机
		engineRelayUntil.Store(now + engineHoldSeconds)
		relayedTotal.Add(1)
		return true
	}
	if engineStopped.CompareAndSwap(true, false) {
		log.Infoln("[MITM] engine resumed (available %s): 恢复新会话解密", formatMiB(avail))
	}
	return false
}

// SetEngineRelaySeconds 外部联动(如 mempressure triggered 档)强制停机 sec 秒。
func SetEngineRelaySeconds(sec int) {
	if sec <= 0 {
		return
	}
	until := time.Now().Unix() + int64(sec)
	for {
		cur := engineRelayUntil.Load()
		if cur >= until {
			return
		}
		if engineRelayUntil.CompareAndSwap(cur, until) {
			engineStopped.Store(true)
			return
		}
	}
}

// EngineRung 当前内存阶梯档位(D 端点上报用)。
func EngineRung() string {
	if engineRelayUntil.Load() > time.Now().Unix() {
		return "engineStopped"
	}
	if lowMemoryUntil.Load() > time.Now().Unix() {
		return "scriptsStopped"
	}
	return "normal"
}

func formatMiB(bytes uint64) string {
	return strconv.FormatUint(bytes/(1024*1024), 10) + "MiB"
}
