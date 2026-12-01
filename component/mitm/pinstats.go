package mitm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

// 钉扎豁免状态持久化(对齐 ProjectClash PinnedHost 契约):
// breakers 提升为包级全局后, Handler 每次 apply/配置变更重建都不丢状态;
// exempted/served 两个终态布尔再落盘, 跨 :vpn 重启恢复——
// 否则每次重启都要重新被拒 3 次(10 分钟窗口)才重新豁免, 钉扎 App 期间一直半残。
//
// 落盘文件: <HomeDir>/mitm/pin-state.json, 原子写(tmp+rename), 失败不影响拦截。

var (
	pinStateDir     string
	pinSignalsTotal atomic.Int64
	silentTotal     atomic.Int64
	servedTotal     atomic.Int64
)

const pinStateFile = "pin-state.json"

// SetPinStateDir 设置落盘目录并由调用方(executor)保证目录存在;
// dir 为空时禁用持久化(纯内存态, 兼容测试)。
func SetPinStateDir(dir string) {
	pinStateDir = dir
}

type pinStateEntry struct {
	Host     string `json:"host"`
	Exempted bool   `json:"exempted"`
	Served   bool   `json:"served"`
	LastAt   int64  `json:"lastAt"`
}

// SavePinState 快照 exempted/served 条目并原子落盘。
// record 豁免/served 置位处以 go SavePinState() 异步触发。
func SavePinState() {
	dir := pinStateDir
	if dir == "" {
		return
	}
	breakerMu.Lock()
	entries := make([]pinStateEntry, 0, 16)
	for host, b := range breakers {
		if !b.exempted && !b.served {
			continue
		}
		lastAt := b.lastSilentAt.Unix()
		for _, t := range b.pinEvents {
			if u := t.Unix(); u > lastAt {
				lastAt = u
			}
		}
		if !b.trippedAt.IsZero() {
			if u := b.trippedAt.Unix(); u > lastAt {
				lastAt = u
			}
		}
		entries = append(entries, pinStateEntry{Host: host, Exempted: b.exempted, Served: b.served, LastAt: lastAt})
	}
	breakerMu.Unlock()
	_ = os.MkdirAll(dir, 0o700)
	payload, err := json.Marshal(entries)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, "pin-state-*.tmp")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return
	}
	_ = os.Rename(name, filepath.Join(dir, pinStateFile))
}

// LoadPinState 读取落盘状态并合并进包级 breakers(OR 语义: 落盘终态不撤销运行态)。
func LoadPinState(dir string) {
	if dir == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(dir, pinStateFile))
	if err != nil {
		return
	}
	var entries []pinStateEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return
	}
	if len(entries) == 0 {
		return
	}
	loaded := 0
	breakerMu.Lock()
	for _, e := range entries {
		if e.Host == "" || (!e.Exempted && !e.Served) {
			continue
		}
		b := breakerLocked(e.Host)
		if e.Exempted {
			b.exempted = true
		}
		if e.Served {
			b.served = true
			b.pinEvents = nil
		}
		loaded++
	}
	breakerMu.Unlock()
	if loaded > 0 {
		log.Infoln("[MITM] pin-state restored: %d host(s) (exempted/served)", loaded)
	}
}

// PinnedHostInfo 单 host 钉扎状态(D 端点上报, 对齐 ProjectClash PinnedHost)。
type PinnedHostInfo struct {
	Host     string `json:"host"`
	Count    int    `json:"count"`
	Exempted bool   `json:"exempted"`
	Served   bool   `json:"served"`
	LastAt   int64  `json:"lastAt"`
}

// StatsSnapshot MITM 引擎统计快照(D: GET /mitm/stats)。
type StatsSnapshot struct {
	Rung           string           `json:"rung"`
	EngineRelay    bool             `json:"engineRelay"`
	ScriptsSkipped int64            `json:"scriptsSkipped"`
	RelayedTotal   int64            `json:"relayedSessions"`
	PinSignals     int64            `json:"pinSignals"`
	SilentCloses   int64            `json:"silentCloses"`
	ServedHosts    int64            `json:"servedHosts"`
	Pinned         []PinnedHostInfo `json:"pinned"`
}

// SnapshotStats 生成统计快照。
func SnapshotStats() StatsSnapshot {
	snap := StatsSnapshot{
		Rung:           EngineRung(),
		EngineRelay:    engineRelayUntil.Load() > time.Now().Unix(),
		ScriptsSkipped: skippedTotal.Load(),
		RelayedTotal:   relayedTotal.Load(),
		PinSignals:     pinSignalsTotal.Load(),
		SilentCloses:   silentTotal.Load(),
		ServedHosts:    servedTotal.Load(),
		Pinned:         make([]PinnedHostInfo, 0, 8),
	}
	breakerMu.Lock()
	for host, b := range breakers {
		if !b.exempted && !b.served && len(b.pinEvents) == 0 && b.lastSilentAt.IsZero() && b.trippedAt.IsZero() {
			continue
		}
		lastAt := b.lastSilentAt.Unix()
		for _, t := range b.pinEvents {
			if u := t.Unix(); u > lastAt {
				lastAt = u
			}
		}
		if !b.trippedAt.IsZero() {
			if u := b.trippedAt.Unix(); u > lastAt {
				lastAt = u
			}
		}
		snap.Pinned = append(snap.Pinned, PinnedHostInfo{
			Host:     host,
			Count:    len(b.pinEvents),
			Exempted: b.exempted,
			Served:   b.served,
			LastAt:   lastAt,
		})
	}
	breakerMu.Unlock()
	return snap
}
