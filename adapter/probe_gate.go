package adapter

// 测速准入闸门（移植自 ProjectClash probe_admission.go）
// interactive(手动/前台测速) 上限 16；background(provider 健康检查) 上限 10 且为 interactive 让路。
// 作用：多 provider 并发健康检查时削平测速风暴（CPU/内存/发热峰值），
// 手动测速永远优先。测速风暴平息后(probeSettler) GC+FreeOSMemory 归还内存。

import (
	"container/list"
	"context"
	"errors"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

var ErrURLTestDeferred = errors.New("url test deferred: memory admission")

const (
	probeInteractiveCap = 16
	probeBackgroundCap  = 10
	probeSettleQuiet    = 3 * time.Second
	probeSettleFloor    = 8
)

type backgroundProbeKey struct{}

// WithBackgroundProbe 标记本次测速为后台探测（provider 健康检查等），受 background 闸门约束并让路前台。
func WithBackgroundProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundProbeKey{}, true)
}

func IsBackgroundProbe(ctx context.Context) bool {
	v, _ := ctx.Value(backgroundProbeKey{}).(bool)
	return v
}

type probeWaiter struct {
	ready   chan struct{}
	granted bool
}

type probeSlots struct {
	mu                  sync.Mutex
	interactiveInFlight int
	backgroundInFlight  int
	interactiveQueue    list.List
	backgroundQueue     list.List
}

func (s *probeSlots) interactiveRoom() bool {
	return s.interactiveInFlight < probeInteractiveCap
}

func (s *probeSlots) backgroundRoom() bool {
	return s.interactiveQueue.Len() == 0 &&
		s.interactiveInFlight+s.backgroundInFlight < probeBackgroundCap
}

func (s *probeSlots) dispatch() {
	for s.interactiveQueue.Len() > 0 && s.interactiveRoom() {
		waiter := s.interactiveQueue.Remove(s.interactiveQueue.Front()).(*probeWaiter)
		waiter.granted = true
		s.interactiveInFlight++
		close(waiter.ready)
	}
	for s.backgroundQueue.Len() > 0 && s.backgroundRoom() {
		waiter := s.backgroundQueue.Remove(s.backgroundQueue.Front()).(*probeWaiter)
		waiter.granted = true
		s.backgroundInFlight++
		close(waiter.ready)
	}
}

// admit 返回 end 释放函数；ok=false 表示排队期间 ctx 超时被降级。
func (s *probeSlots) admit(ctx context.Context, background bool) (end func(), ok bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	s.mu.Lock()
	queue := &s.interactiveQueue
	room := queue.Len() == 0 && s.interactiveRoom()
	if background {
		queue = &s.backgroundQueue
		room = queue.Len() == 0 && s.backgroundRoom()
	}
	if room {
		if background {
			s.backgroundInFlight++
		} else {
			s.interactiveInFlight++
		}
		s.mu.Unlock()
		return s.releaser(background), true
	}
	waiter := &probeWaiter{ready: make(chan struct{})}
	element := queue.PushBack(waiter)
	s.mu.Unlock()

	select {
	case <-waiter.ready:
		return s.releaser(background), true
	case <-ctx.Done():
		s.mu.Lock()
		if waiter.granted {
			s.release(background)
		} else {
			queue.Remove(element)
			s.dispatch()
		}
		s.mu.Unlock()
		return nil, false
	}
}

func (s *probeSlots) releaser(background bool) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.release(background)
			s.mu.Unlock()
		})
	}
}

func (s *probeSlots) release(background bool) {
	if background {
		s.backgroundInFlight--
	} else {
		s.interactiveInFlight--
	}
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
// ok=false 时调用方应返回 ErrURLTestDeferred，且不得更新节点存活状态/延迟历史。
func admitURLTest(ctx context.Context) (end func(), ok bool) {
	background := IsBackgroundProbe(ctx)
	end, ok = probeGateSlots.admit(ctx, background)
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
