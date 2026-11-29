package adapter

// 后台测速准入闸门（移植自 ProjectClash probe_admission.go，按 ClashBox 实际场景裁剪）
// 仅约束后台探测（provider 健康检查, WithBackgroundProbe 标记）: 全局并发上限 10,
// 削平多 provider 并发健康检查风暴（CPU/内存/发热峰值）。
// 前台/手动测速（无 background 标记）不限流且冻结后台放行: 手动测速独占网络,
// 延迟准确、出结果快; 结束后自动唤醒排队中的后台测速。
// 排队等待不吃测速超时预算（WithURLTestTimeout 仅传值，拿到闸门后才施加限时）。
// 测速风暴平息后(probeSettler) GC+FreeOSMemory 归还内存。

import (
	"container/list"
	"context"
	"errors"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

var ErrURLTestDeferred = errors.New("url test deferred: memory admission")

const (
	probeBackgroundCap = 10
	probeSettleQuiet   = 3 * time.Second
	probeSettleFloor   = 8
)

type backgroundProbeKey struct{}

// WithBackgroundProbe 标记本次测速为后台探测（provider 健康检查等），受全局闸门约束。
func WithBackgroundProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundProbeKey{}, true)
}

func IsBackgroundProbe(ctx context.Context) bool {
	v, _ := ctx.Value(backgroundProbeKey{}).(bool)
	return v
}

type urlTestTimeoutKey struct{}

// WithURLTestTimeout 携带后台测速的超时预算（仅传值不设 deadline）：
// 排队等待不吃预算，拿到闸门后才由 URLTest 施加 context.WithTimeout。
func WithURLTestTimeout(ctx context.Context, timeout time.Duration) context.Context {
	return context.WithValue(ctx, urlTestTimeoutKey{}, timeout)
}

func urlTestTimeoutOf(ctx context.Context) (time.Duration, bool) {
	timeout, ok := ctx.Value(urlTestTimeoutKey{}).(time.Duration)
	return timeout, ok
}

// interactiveInFlight: 前台/手动测速进行中的数量。
// >0 时后台闸门停止放行(已在跑的后台测速自然结束), 前台测速独占网络, 保证手动测速延迟准确、出结果快。
var interactiveInFlight int32

type probeWaiter struct {
	ready   chan struct{}
	granted bool
}

type probeSlots struct {
	mu       sync.Mutex
	inFlight int
	queue    list.List
}

func (s *probeSlots) room() bool {
	return s.inFlight < probeBackgroundCap &&
		atomic.LoadInt32(&interactiveInFlight) == 0
}

func (s *probeSlots) dispatch() {
	for s.queue.Len() > 0 && s.room() {
		waiter := s.queue.Remove(s.queue.Front()).(*probeWaiter)
		waiter.granted = true
		s.inFlight++
		close(waiter.ready)
	}
}

// admit 返回 end 释放函数；ok=false 表示排队期间 ctx 取消被降级。
// ctx 应为无 deadline 的生命周期 ctx（排队不限时，由调用方保证）。
func (s *probeSlots) admit(ctx context.Context) (end func(), ok bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	s.mu.Lock()
	if s.queue.Len() == 0 && s.room() {
		s.inFlight++
		s.mu.Unlock()
		return s.releaser(), true
	}
	waiter := &probeWaiter{ready: make(chan struct{})}
	element := s.queue.PushBack(waiter)
	s.mu.Unlock()

	select {
	case <-waiter.ready:
		return s.releaser(), true
	case <-ctx.Done():
		s.mu.Lock()
		if waiter.granted {
			s.release()
		} else {
			s.queue.Remove(element)
			s.dispatch()
		}
		s.mu.Unlock()
		return nil, false
	}
}

func (s *probeSlots) releaser() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.release()
			s.mu.Unlock()
		})
	}
}

func (s *probeSlots) release() {
	s.inFlight--
	s.dispatch()
}

// probeSettler: 测速风暴平息后(静默 probeSettleQuiet 且累计 >= probeSettleFloor 次)
// 执行 GC+FreeOSMemory，把测速期间膨胀的堆归还给系统。
type probeSettler struct {
	mu       sync.Mutex
	quiet    time.Duration
	inflight int
	ran      int
	timer    *time.Timer
	epoch    uint64
}

func (s *probeSettler) began() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight++
	s.ran++
	s.epoch++
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

func (s *probeSettler) ended() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	if s.inflight == 0 && s.ran >= probeSettleFloor {
		s.epoch++
		epoch := s.epoch
		s.timer = time.AfterFunc(s.quiet, func() { s.settle(epoch) })
	}
}

func (s *probeSettler) settle(epoch uint64) {
	s.mu.Lock()
	if s.inflight > 0 || s.ran < probeSettleFloor || s.epoch != epoch {
		s.mu.Unlock()
		return
	}
	s.ran, s.timer = 0, nil
	s.mu.Unlock()
	runtime.GC()
	debug.FreeOSMemory()
}

var (
	probeGateSlots   = &probeSlots{}
	probeGateSettler = &probeSettler{quiet: probeSettleQuiet}
)

// admitURLTest: 所有节点测速的统一准入口。
// 前台/手动测速(无 background 标记)不限流, 保持原有并发行为, 并冻结后台闸门放行;
// 后台探测走全局闸门(削平多 provider 并发风暴), 排队使用无 deadline 的生命周期 ctx。
// ok=false 时调用方应返回 ErrURLTestDeferred，且不得更新节点存活状态/延迟历史。
func admitURLTest(ctx context.Context) (end func(), ok bool) {
	if !IsBackgroundProbe(ctx) {
		atomic.AddInt32(&interactiveInFlight, 1)
		probeGateSettler.began()
		var once sync.Once
		return func() {
			once.Do(func() {
				atomic.AddInt32(&interactiveInFlight, -1)
				probeGateSettler.ended()
				// 前台测速结束, 唤醒排队中的后台测速
				probeGateSlots.mu.Lock()
				probeGateSlots.dispatch()
				probeGateSlots.mu.Unlock()
			})
		}, true
	}
	end, ok = probeGateSlots.admit(ctx)
	if !ok {
		return nil, false
	}
	probeGateSettler.began()
	var once sync.Once
	return func() {
		once.Do(func() {
			probeGateSettler.ended()
			end()
		})
	}, true
}
