package net

// ★ 低内存转发(ProjectClash 同款裁剪版): 运行时开关(默认关闭), 开启后 relay 稳态缓冲从
//   sing 标准 32KB 显著下降——ReadWaiter 路径(TCP 常见)恒 16KB, 非 ReadWaiter 路径 2KB 稳态
//   且单包读满 2KB 即升级 16KB burst(全局 2MB/128 并发预算防失控), 高并发连接内存收益显著。

import (
	"errors"
	"io"
	"sync/atomic"
	"syscall"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	E "github.com/metacubex/sing/common/exceptions"
	N "github.com/metacubex/sing/common/network"
)

var relayLowMemoryEnabled atomic.Bool

// SetRelayLowMemory: 低内存转发运行时开关(模块层 IPC 注入, 默认关闭)
func SetRelayLowMemory(enabled bool) { relayLowMemoryEnabled.Store(enabled) }

// RelayLowMemoryEnabled: 低内存转发开关当前状态
func RelayLowMemoryEnabled() bool { return relayLowMemoryEnabled.Load() }

// relayCopy: 按开关分派——关闭走 sing 标准 bufio.Copy, 开启走低内存实现
func relayCopy(destination io.Writer, source io.Reader) (int64, error) {
	if relayLowMemoryEnabled.Load() {
		return relayCopyLowMemory(destination, source)
	}
	return bufio.Copy(destination, source)
}

const lowMemoryRelayMTU = 2 * 1024

func relayCopyLowMemory(destination io.Writer, source io.Reader) (n int64, err error) {
	if source == nil {
		return 0, E.New("nil reader")
	}
	if destination == nil {
		return 0, E.New("nil writer")
	}

	originSource := source
	var readCounters, writeCounters []N.CountFunc
	possiblyReplaceable := bufio.MaxCopyExtendedOnceTimes
	for {
		if buffered, ok := source.(*BufferedConn); ok && buffered.r != nil && buffered.r.Buffered() == 0 {
			buffered.r = nil
		}
		source, readCounters = N.UnwrapCountReader(source, readCounters)
		destination, writeCounters = N.UnwrapCountWriter(destination, writeCounters)

		if cachedSource, isCached := source.(N.CachedReader); isCached {
			cachedBuffer := cachedSource.ReadCached()
			if cachedBuffer != nil {
				dataLen := cachedBuffer.Len()
				_, err = destination.Write(cachedBuffer.Bytes())
				cachedBuffer.Release()
				if err != nil {
					return
				}
				countRelayBytes(readCounters, int64(dataLen))
				countRelayBytes(writeCounters, int64(dataLen))
				continue
			}
		}

		replaceableReader, readerPossiblyReplaceable := source.(N.ReaderPossiblyReplaceable)
		replaceableWriter, writerPossiblyReplaceable := destination.(N.WriterPossiblyReplaceable)
		if possiblyReplaceable != 0 && ((readerPossiblyReplaceable && replaceableReader.ReaderPossiblyReplaceable()) ||
			(writerPossiblyReplaceable && replaceableWriter.WriterPossiblyReplaceable())) {
			possiblyReplaceable--
			var copied int64
			streamReader := &boundedRelayReader{Reader: source}
			copied, err = bufio.CopyExtendedOnce(newBoundedRelayWriter(destination), streamReader, readCounters, writeCounters)
			n += copied
			if err != nil {
				if n == copied {
					err = N.ReportHandshakeFailure(originSource, err)
				}
				if errors.Is(err, io.EOF) {
					err = nil
				}
				return
			}
			if streamReader.pendingError != nil {
				if !errors.Is(streamReader.pendingError, io.EOF) {
					err = streamReader.pendingError
				}
				return
			}
			continue
		}
		break
	}

	var copied int64
	copied, err = streamRelayCopy(newBoundedRelayWriter(destination), newBoundedRelayReader(source), originSource, readCounters, writeCounters)
	n += copied
	return
}

type boundedRelayReader struct {
	io.Reader
	pendingError error
}

func (r *boundedRelayReader) ReadBuffer(buffer *buf.Buffer) error {
	if r.pendingError != nil {
		return r.pendingError
	}
	n, err := r.Reader.Read(buffer.FreeBytes())
	buffer.Truncate(buffer.Len() + n)
	if n > 0 {
		r.pendingError = err
		return nil
	}
	return err
}

func (r *boundedRelayReader) UpstreamReader() any { return r.Reader }

func (r *boundedRelayReader) CreateReadWaiter() (N.ReadWaiter, bool) {
	return bufio.CreateReadWaiter(r.Reader)
}

type boundedRelaySyscallReader struct {
	*boundedRelayReader
	syscall.Conn
}

func newBoundedRelayReader(source io.Reader) N.ExtendedReader {
	reader := &boundedRelayReader{Reader: source}
	if conn, ok := source.(syscall.Conn); ok {
		return &boundedRelaySyscallReader{boundedRelayReader: reader, Conn: conn}
	}
	return reader
}

func newBoundedRelayWriter(destination io.Writer) *boundedRelayWriter {
	return &boundedRelayWriter{
		ExtendedWriter: bufio.NewExtendedWriter(destination),
		upstream:       destination,
	}
}

func countRelayBytes(counters []N.CountFunc, size int64) {
	for _, counter := range counters {
		counter(size)
	}
}

type boundedRelayWriter struct {
	N.ExtendedWriter
	upstream io.Writer
}

func (*boundedRelayWriter) WriterMTU() int {
	return lowMemoryRelayMTU
}

func (w *boundedRelayWriter) UpstreamWriter() any {
	return w.ExtendedWriter
}

func (w *boundedRelayWriter) SyscallConn() (syscall.RawConn, error) {
	if syscallConn, ok := w.upstream.(syscall.Conn); ok {
		return syscallConn.SyscallConn()
	}
	return nil, syscall.EINVAL
}

const (
	relayBurstMTU    = 16 * 1024
	relayBurstBudget = 2 * 1024 * 1024
)

var relayBurstsHeld atomic.Int64

func acquireRelayBurst() bool {
	for {
		held := relayBurstsHeld.Load()
		if held >= relayBurstBudget/relayBurstMTU {
			return false
		}
		if relayBurstsHeld.CompareAndSwap(held, held+1) {
			return true
		}
	}
}

func releaseRelayBurst() { relayBurstsHeld.Add(-1) }

func streamRelayCopy(destination *boundedRelayWriter, source N.ExtendedReader, originSource io.Reader, readCounters, writeCounters []N.CountFunc) (int64, error) {
	small := N.NewReadWaitOptions(source, destination)
	burst := small
	if burstMTU := relayBurstMTU - burst.FrontHeadroom - burst.RearHeadroom; burst.MTU > 0 && burst.MTU < burstMTU {
		burst.MTU = burstMTU
	}
	if readWaiter, waits := bufio.CreateReadWaiter(source); waits {
		readWaiter.InitializeReadWaiter(burst)
		return waitRelayCopy(destination, readWaiter, originSource, readCounters, writeCounters)
	}
	if small.MTU <= 0 || small.MTU >= burst.MTU {
		return bufio.CopyExtendedWithPool(originSource, destination, source, readCounters, writeCounters)
	}
	return burstRelayCopy(destination, source, originSource, readCounters, writeCounters, small, burst)
}

func waitRelayCopy(destination N.ExtendedWriter, source N.ReadWaiter, originSource io.Reader, readCounters, writeCounters []N.CountFunc) (n int64, err error) {
	var notFirstTime bool
	for {
		buffer, waitErr := source.WaitReadBuffer()
		if waitErr != nil {
			if !errors.Is(waitErr, io.EOF) {
				err = waitErr
			}
			return
		}
		dataLen := buffer.Len()
		err = destination.WriteBuffer(buffer)
		if err != nil {
			buffer.Leak()
			if !notFirstTime {
				err = N.ReportHandshakeFailure(originSource, err)
			}
			return
		}
		n += int64(dataLen)
		countRelayBytes(readCounters, int64(dataLen))
		countRelayBytes(writeCounters, int64(dataLen))
		notFirstTime = true
	}
}

func burstRelayCopy(destination N.ExtendedWriter, source N.ExtendedReader, originSource io.Reader, readCounters, writeCounters []N.CountFunc, small, burst N.ReadWaitOptions) (n int64, err error) {
	options := small
	bursting := false
	defer func() {
		if bursting {
			releaseRelayBurst()
		}
	}()
	var notFirstTime bool
	for {
		buffer := options.NewBuffer()
		err = source.ReadBuffer(buffer)
		if err != nil {
			buffer.Release()
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return
		}
		dataLen := buffer.Len()
		options.PostReturn(buffer)
		err = destination.WriteBuffer(buffer)
		if err != nil {
			buffer.Leak()
			if !notFirstTime {
				err = N.ReportHandshakeFailure(originSource, err)
			}
			return
		}
		n += int64(dataLen)
		countRelayBytes(readCounters, int64(dataLen))
		countRelayBytes(writeCounters, int64(dataLen))
		notFirstTime = true
		switch {
		case !bursting && dataLen >= small.MTU && acquireRelayBurst():
			bursting, options = true, burst
		case bursting && dataLen < burst.MTU:
			releaseRelayBurst()
			bursting, options = false, small
		}
	}
}
