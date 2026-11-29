package provider

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
}

type HealthCheck struct {
	ctx             context.Context
	ctxCancel       context.CancelFunc
	url             string
	extra           map[string]*extraOption
	mu              sync.Mutex
	proxies         []C.Proxy
	interval        time.Duration
	lazy            bool
	expectedStatus  utils.IntRanges[uint16]
	lastTouch       atomic.TypedValue[time.Time]
	singleDo        *singledo.Single[struct{}]
	timeout         time.Duration
	periodicRunning atomic.Bool
}

// ★ 熄屏节流: 宿主通过 RPC setHealthCheckThrottle 设置(熄屏 10 分钟后 true / 亮屏 false)。
// true 时周期测速降频至 1/(1+healthCheckThrottleSkipN) (60s→300s), 已有连接转发不受影响。
var healthCheckThrottled atomic.Bool

const healthCheckThrottleSkipN = 4

// 测速并发分档:
// burst: 首轮/手动触发/订阅更新 — 快速产出 alive 节点(消除兜底组黑洞窗口)
// ★ 2026-11-27 周期摊薄定案: 周期 tick 原与首轮同为 20 并发, 169 节点×unified-delay 双请求
//   在 30s 内集中跑完, 每 60s 一次 CPU burst 40%+ 持续 20-30s(实测对齐 provider 测速时间戳),
//   是"亮屏后台使用其它应用发热"主因(GC 384MB 修复后依然存在, 部署验证 CPU 基本不变)。
//   改为周期 3 并发摊薄: 全轮 ≈34s 仍在 60s 周期内完成、数据同样新鲜, CPU 峰值 40%+→~6%。
const (
	healthCheckBurstLimit    = 20
	healthCheckPeriodicLimit = 3
)

// SetHealthCheckThrottle 由宿主在熄屏/亮屏时调用: true=熄屏节流(周期测速降频), false=恢复
func SetHealthCheckThrottle(on bool) {
	healthCheckThrottled.Store(on)
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	go hc.check()
	skipTicks := 0
	for {
		select {
		case <-ticker.C:
			if healthCheckThrottled.Load() {
				skipTicks++
				if skipTicks <= healthCheckThrottleSkipN {
					log.Debugln("Skip health check tick due to screen-off throttle (%d/%d)", skipTicks, healthCheckThrottleSkipN)
					continue
				}
			}
			skipTicks = 0
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.checkPeriodic()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.proxies = proxies
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

// check: 首轮/手动触发/订阅更新, 走 singleDo(1s 合并) 高并发快速产出 alive 节点
func (hc *HealthCheck) check() {
	hc.doCheck(healthCheckBurstLimit, true)
}

// checkPeriodic: 周期 tick 专用, 低并发摊薄(见 healthCheckPeriodicLimit 注释)。
// 不走 singleDo: 避免手动全速轮被慢速周期轮卡住等待(singleDo 共享结果)。
// periodicRunning 防重叠: 上一轮未完成时跳过新 tick(下个周期的数据比上一轮尾部更值得等)。
func (hc *HealthCheck) checkPeriodic() {
	if len(hc.proxies) == 0 {
		return
	}
	if !hc.periodicRunning.CompareAndSwap(false, true) {
		log.Debugln("Skip periodic health check: previous round still running")
		return
	}
	go func() {
		defer hc.periodicRunning.Store(false)
		hc.doCheck(healthCheckPeriodicLimit, false)
	}()
}

func (hc *HealthCheck) doCheck(limit int, single bool) {
	if len(hc.proxies) == 0 {
		return
	}

	run := func() (struct{}, error) {
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		b := new(errgroup.Group)
		b.SetLimit(limit)

		// execute default health check
		option := &extraOption{filters: nil, expectedStatus: hc.expectedStatus}
		hc.execute(b, hc.url, id, option)

		// execute extra health check
		if len(hc.extra) != 0 {
			for url, option := range hc.extra {
				hc.execute(b, url, id, option)
			}
		}
		_ = b.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	}

	if single {
		_, _, _ = hc.singleDo.Do(run)
	} else {
		_, _ = run()
	}
}

func (hc *HealthCheck) execute(b *errgroup.Group, url, uid string, option *extraOption) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}

	var filterReg *regexp2.Regexp
	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
		if len(option.filters) != 0 {
			filters := make([]string, 0, len(option.filters))
			for filter := range option.filters {
				filters = append(filters, filter)
			}

			filterReg = regexp2.MustCompile(strings.Join(filters, "|"), regexp2.None)
		}
	}

	for _, proxy := range hc.proxies {
		// skip proxies that do not require health check
		if filterReg != nil {
			if match, _ := filterReg.MatchString(proxy.Name()); !match {
				continue
			}
		}

		p := proxy
		b.Go(func() error {
			// 后台探测: 走全局闸门(排队不限时), 超时预算仅传值, 拿到闸门后才施加
			ctx := adapter.WithURLTestTimeout(adapter.WithBackgroundProbe(hc.ctx), hc.timeout)
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), url, uid)
			_, err := p.URLTest(ctx, url, expectedStatus)
			if errors.Is(err, adapter.ErrURLTestDeferred) {
				log.Debugln("Health Check deferred, proxy: %s, url: %s, uid: {%s}", p.Name(), url, uid)
				return nil
			}
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), url, p.AliveForTestUrl(url), p.LastDelayForTestUrl(url), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[struct{}](time.Second),
	}
}
