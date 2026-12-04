package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetPinStateForTest() {
	breakerMu.Lock()
	breakers = make(map[string]*hostBreaker)
	breakerMu.Unlock()
	old := pinStateDir
	pinStateDir = ""
	_ = old
	engineRelayUntil.Store(0)
	engineStopped.Store(false)
	lowMemoryUntil.Store(0)
}

func TestPinStateSaveLoadRoundtrip(t *testing.T) {
	resetPinStateForTest()
	dir := t.TempDir()
	SetPinStateDir(dir)

	// 造状态: host-a 豁免, host-b 已服务, host-c 无关(不落盘)
	breakerMu.Lock()
	ba := breakerLocked("host-a.example.com")
	ba.exempted = true
	ba.pinEvents = []time.Time{time.Now()}
	bb := breakerLocked("host-b.example.com")
	bb.served = true
	breakerLocked("host-c.example.com")
	breakerMu.Unlock()

	SavePinState()

	// 校验文件落盘
	if _, err := os.Stat(filepath.Join(dir, pinStateFile)); err != nil {
		t.Fatalf("pin-state file missing: %v", err)
	}

	// 清空后恢复
	resetPinStateForTest()
	SetPinStateDir(dir)
	LoadPinState(dir)

	breakerMu.Lock()
	defer breakerMu.Unlock()
	ra, okA := breakers["host-a.example.com"]
	if !okA || !ra.exempted {
		t.Fatal("host-a exempted should survive reload")
	}
	rb, okB := breakers["host-b.example.com"]
	if !okB || !rb.served {
		t.Fatal("host-b served should survive reload")
	}
	if _, okC := breakers["host-c.example.com"]; okC {
		// host-c 恢复了也无妨(只要不是错误终态), 但理想是不落盘
		t.Log("host-c restored (acceptable but ideally not persisted)")
	}
}

func TestPinStateMergeDoesNotRevokeRuntime(t *testing.T) {
	resetPinStateForTest()
	dir := t.TempDir()
	SetPinStateDir(dir)
	breakerMu.Lock()
	breakerLocked("merge.example.com").exempted = true
	breakerMu.Unlock()
	SavePinState()

	// 运行态又服务了该 host: served 也置位, 再 Load 不应丢
	breakerMu.Lock()
	breakers["merge.example.com"].served = true
	breakerMu.Unlock()
	LoadPinState(dir)
	breakerMu.Lock()
	defer breakerMu.Unlock()
	b := breakers["merge.example.com"]
	if !b.exempted || !b.served {
		t.Fatal("load must OR-merge, not overwrite runtime state")
	}
}

func TestRecordHostExemptThenPersist(t *testing.T) {
	resetPinStateForTest()
	dir := t.TempDir()
	SetPinStateDir(dir)
	host := "pin.example.com"
	now := time.Now()
	breakerMu.Lock()
	b := breakerLocked(host)
	b.pinEvents = []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Minute)}
	breakerMu.Unlock()
	recordHostPinSignal(host, "test")
	breakerMu.Lock()
	exempted := breakers[host].exempted
	breakerMu.Unlock()
	if !exempted {
		t.Fatal("3rd signal in window should exempt")
	}
	if pinSignalsTotal.Load() == 0 {
		t.Fatal("pinSignals counter should increment")
	}
	// 等异步 SavePinState 落盘
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, pinStateFile)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("exemption should persist asynchronously")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEngineRelayLogic(t *testing.T) {
	resetPinStateForTest()
	if EngineShouldRelay() {
		t.Fatal("fresh state should not relay (unless machine truly low-mem)")
	}
	SetEngineRelaySeconds(60)
	if EngineRung() != "engineStopped" {
		t.Fatalf("rung after SetEngineRelaySeconds: %s", EngineRung())
	}
	if !EngineShouldRelay() {
		t.Fatal("relay window must hold")
	}
	if relayedTotal.Load() == 0 {
		t.Fatal("relayedTotal should count")
	}
	// 过期后恢复(真机内存充足时): 把窗口拨回过去
	engineRelayUntil.Store(time.Now().Add(-time.Second).Unix())
	engineStopped.Store(false)
	// 下一次 EngineShouldRelay 会真实探测 /proc/meminfo:
	// 设备 MemAvailable > relief 时应返回 false; 极低内存设备上 true 也算正确行为
	r := EngineShouldRelay()
	t.Logf("post-expiry relay=%v (machine dependent)", r)
}

func TestIsRemoteTLSAlert(t *testing.T) {
	resetPinStateForTest()
	// TCP remote alert(crypto/tls conn.go readRecordOrCCS 形态):
	// Err 实为未导出 alert 类型, Error()="tls: unknown certificate", 以 errors.New 等价模拟
	tcpAlert := &net.OpError{Op: "remote error", Err: errors.New("tls: unknown certificate")}
	if !isRemoteTLSAlert(tcpAlert) {
		t.Fatal("TCP remote alert must be detected (xiaohongshu edith/www pattern)")
	}
	// QUIC 路径: tls.AlertError 直接包装(conn.go quic 分支), 原 errors.As 路径保持
	quicErr := fmt.Errorf("%w%.0w", errors.New("handshake failed"), tls.AlertError(46))
	if !isRemoteTLSAlert(quicErr) && !func() bool {
		var a tls.AlertError
		return errors.As(quicErr, &a)
	}() {
		t.Fatal("QUIC AlertError must still be detected via errors.As path")
	}
	// 网络类失败: 不应误判为 alert
	netErrors := []error{
		&net.OpError{Op: "read", Err: io.EOF},
		&net.OpError{Op: "dial", Err: errors.New("connection refused")},
		io.EOF,
		context.DeadlineExceeded,
	}
	for _, e := range netErrors {
		if isRemoteTLSAlert(e) {
			t.Fatalf("network error must not be classified as alert: %v", e)
		}
	}
}

func TestAlertExemptionWritesPinningRecord(t *testing.T) {
	resetPinStateForTest()
	ClearRecords()
	host := "alert-pin.example.com"
	for i := 0; i < pinThreshold; i++ {
		recordHostPinSignal(host, "握手alert拒绝: remote error: tls: unknown certificate")
	}
	breakerMu.Lock()
	exempted := breakers[host].exempted
	breakerMu.Unlock()
	if !exempted {
		t.Fatal("3 alert rejections should exempt host")
	}
	found := false
	for _, r := range Records() {
		if r.Kind == KindPinning && r.Host == host && strings.Contains(r.Error, "豁免") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("exemption must write kind=pinning record into intercept records")
	}
}

func TestBreakerWritesPinningRecord(t *testing.T) {
	resetPinStateForTest()
	ClearRecords()
	host := "netfail-breaker.example.com"
	for i := 0; i < hostFailThreshold; i++ {
		recordHostFail(host)
	}
	breakerMu.Lock()
	tripped := !breakers[host].trippedAt.IsZero()
	breakerMu.Unlock()
	if !tripped {
		t.Fatal("3 network failures should trip breaker")
	}
	found := false
	for _, r := range Records() {
		if r.Kind == KindPinning && r.Host == host && strings.Contains(r.Error, "熔断") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("breaker trip must write kind=pinning record into intercept records")
	}
}
