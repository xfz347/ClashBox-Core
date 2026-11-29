package net

import (
	"bytes"
	"math/rand"
	"testing"
)

// TestRelayCopySwitchDispatch: 开关状态分派正确性
func TestRelayCopySwitchDispatch(t *testing.T) {
	defer SetRelayLowMemory(false)
	SetRelayLowMemory(true)
	if !RelayLowMemoryEnabled() {
		t.Fatal("switch on failed")
	}
	SetRelayLowMemory(false)
	if RelayLowMemoryEnabled() {
		t.Fatal("switch off failed")
	}
}

// TestRelayBurstBudget: 16KB burst 全局预算(2MB/128 并发)满载拒新, 释放后可再取
func TestRelayBurstBudget(t *testing.T) {
	held := relayBurstsHeld.Load()
	defer relayBurstsHeld.Store(held)
	relayBurstsHeld.Store(0)

	acquired := 0
	for i := 0; i < relayBurstBudget/relayBurstMTU; i++ {
		if !acquireRelayBurst() {
			t.Fatalf("acquire %d failed before budget", i)
		}
		acquired++
	}
	if acquireRelayBurst() {
		t.Fatal("acquired beyond budget")
	}
	releaseRelayBurst()
	if !acquireRelayBurst() {
		t.Fatal("release did not free slot")
	}
	releaseRelayBurst()
}

// TestRelayCopyLowMemoryIntegrity: 开关开启时 1MB 数据经低内存路径(2KB 稳态→16KB burst)完整转发
func TestRelayCopyLowMemoryIntegrity(t *testing.T) {
	SetRelayLowMemory(true)
	defer SetRelayLowMemory(false)

	rng := rand.New(rand.NewSource(42))
	payload := make([]byte, 1<<20)
	_, _ = rng.Read(payload)

	output := &bytes.Buffer{}
	n, err := relayCopyLowMemory(output, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("relayCopyLowMemory error: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("copied %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(output.Bytes(), payload) {
		t.Fatal("output differs from input")
	}
}

// TestRelayCopyStandardIntegrity: 开关关闭时走标准 bufio.Copy, 数据完整
func TestRelayCopyStandardIntegrity(t *testing.T) {
	SetRelayLowMemory(false)

	rng := rand.New(rand.NewSource(7))
	payload := make([]byte, 256*1024)
	_, _ = rng.Read(payload)

	output := &bytes.Buffer{}
	n, err := relayCopy(output, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("relayCopy error: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("copied %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(output.Bytes(), payload) {
		t.Fatal("output differs from input")
	}
}
