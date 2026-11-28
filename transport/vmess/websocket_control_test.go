package vmess

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

// 写一个控制帧头: FIN=fin, opcode, 声明长度 declared(不必真的发送等量载荷)。
// masked 时按 RFC6455 补 4 字节掩码 key; extra 为帧头后跟的少量字节(如关闭码)。
// 参见 MetaCubeX/mihomo#3528: SkipHeaderCheck=true 时对端可用伪造帧头让
// ControlFrameHandler 按声明长度一次性分配任意大内存。
func writeControlFrameHeader(conn net.Conn, opcode ws.OpCode, declared uint64, fin bool, masked bool, extra ...byte) {
	var buf bytes.Buffer
	first := byte(opcode)
	if fin {
		first |= 0x80
	}
	buf.WriteByte(first)
	second := byte(0x7f) // 8 字节扩展长度
	if masked {
		second |= 0x80
	}
	buf.WriteByte(second)
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], declared)
	buf.Write(lenBuf[:])
	if masked {
		buf.Write([]byte{1, 2, 3, 4})
	}
	buf.Write(extra)
	conn.Write(buf.Bytes())
}

// 断言一次 Read 立刻返回协议错误且没有发生大内存分配。
func assertReadFailsFast(t *testing.T, c *websocketConn) error {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	buf := make([]byte, 1024)
	_, err := c.Read(buf)
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
		t.Fatalf("unexpected large allocation: %d bytes", alloc)
	}
	return err
}

// 服务端向客户端发送声明 64MiB 载荷的控制帧头(只跟 2 字节):
// 客户端应立刻返回 ErrProtocolControlPayloadOverflow 而非分配 64MiB 等待数据。
func TestControlFrameOversizedPayload(t *testing.T) {
	// 客户端侧读: 对端(服务端)帧不掩码
	for _, opcode := range []ws.OpCode{ws.OpClose, ws.OpPing, ws.OpPong} {
		clientConn, serverConn := net.Pipe()
		wsConn := newWebsocketConn(clientConn, ws.StateClientSide)
		go func(op ws.OpCode) {
			// close 帧带 2 字节关闭码 1000, ping/pong 只发帧头
			if op == ws.OpClose {
				writeControlFrameHeader(serverConn, op, 64<<20, true, false, 0x03, 0xe8)
			} else {
				writeControlFrameHeader(serverConn, op, 64<<20, true, false)
			}
			time.Sleep(2 * time.Second) // 维持连接: 若误分配, Read 会阻塞等数据而非返回
			serverConn.Close()
		}(opcode)
		err := assertReadFailsFast(t, wsConn)
		if !errors.Is(err, ws.ErrProtocolControlPayloadOverflow) {
			t.Fatalf("opcode %#x client side: got %v, want ErrProtocolControlPayloadOverflow", opcode, err)
		}
		clientConn.Close()
	}
	// 服务端侧读: 对端(客户端)帧必须掩码
	for _, opcode := range []ws.OpCode{ws.OpClose, ws.OpPing, ws.OpPong} {
		clientConn, serverConn := net.Pipe()
		wsConn := newWebsocketConn(serverConn, ws.StateServerSide)
		go func(op ws.OpCode) {
			if op == ws.OpClose {
				writeControlFrameHeader(clientConn, op, 64<<20, true, true, 0x03, 0xe8)
			} else {
				writeControlFrameHeader(clientConn, op, 64<<20, true, true)
			}
			time.Sleep(2 * time.Second)
			clientConn.Close()
		}(opcode)
		err := assertReadFailsFast(t, wsConn)
		if !errors.Is(err, ws.ErrProtocolControlPayloadOverflow) {
			t.Fatalf("opcode %#x server side: got %v, want ErrProtocolControlPayloadOverflow", opcode, err)
		}
		serverConn.Close()
	}
}

// 无 FIN(声明分片)的控制帧应返回 ErrProtocolControlNotFinal。
func TestControlFrameNotFinal(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	wsConn := newWebsocketConn(clientConn, ws.StateClientSide)
	go func() {
		writeControlFrameHeader(serverConn, ws.OpPing, 4, false, false, 1, 2, 3, 4)
		time.Sleep(2 * time.Second)
		serverConn.Close()
	}()
	err := assertReadFailsFast(t, wsConn)
	if !errors.Is(err, ws.ErrProtocolControlNotFinal) {
		t.Fatalf("got %v, want ErrProtocolControlNotFinal", err)
	}
	clientConn.Close()
}

// 夹在消息分片之间的超长控制帧经 OnIntermediate 进入, 同样必须被拦截。
func TestIntermediateOversizedControlFrame(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	wsConn := newWebsocketConn(clientConn, ws.StateClientSide)
	go func() {
		// 先发一个非 FIN 的 binary 分片(4 字节), 让 reader 进入 fragmented 状态
		serverConn.Write([]byte{0x02, 0x04, 1, 2, 3, 4})
		time.Sleep(100 * time.Millisecond)
		// 再发声明 64MiB 的 close 帧: 下一次 Read 在 wsutil.Reader.Read 内部
		// 经 OnIntermediate 路径交给 safeControlHandler
		writeControlFrameHeader(serverConn, ws.OpClose, 64<<20, true, false, 0x03, 0xe8)
		time.Sleep(2 * time.Second)
		serverConn.Close()
	}()
	buf := make([]byte, 1024)
	// 第一次 Read 取回分片数据
	n, err := wsConn.Read(buf)
	if err != nil || n != 4 {
		t.Fatalf("first read: n=%d err=%v, want n=4 err=nil", n, err)
	}
	err = assertReadFailsFast(t, wsConn)
	if !errors.Is(err, ws.ErrProtocolControlPayloadOverflow) {
		t.Fatalf("got %v, want ErrProtocolControlPayloadOverflow", err)
	}
	clientConn.Close()
}

// 符合 RFC6455 的正常控制帧照旧处理: 125 字节 ping 应回显 pong, 数据帧不受影响。
func TestControlFrameValidPing(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	wsConn := newWebsocketConn(clientConn, ws.StateClientSide)
	payload := bytes.Repeat([]byte{0xAB}, 125)
	go func() {
		// FIN=1 | ping, 长度 125(直接编码), 服务端帧不掩码
		serverConn.Write(append([]byte{0x89, 125}, payload...))
		// 读回 pong: 客户端帧必须掩码, 帧头2字节 + 掩码key4字节 + 掩码载荷125字节
		pongHeader := make([]byte, 2)
		io.ReadFull(serverConn, pongHeader)
		mask := make([]byte, 4)
		io.ReadFull(serverConn, mask)
		pongBody := make([]byte, 125)
		io.ReadFull(serverConn, pongBody)
		for i := range pongBody {
			pongBody[i] ^= mask[i%4]
		}
		gotPong <- pongBody
	}()
	buf := make([]byte, 1024)
	// Read 不会返回 ping 数据(被控制处理消费), 触发处理即可
	go func() {
		wsConn.Read(buf)
	}()
	select {
	case pong := <-gotPong:
		if !bytes.Equal(pong, payload) {
			t.Fatalf("pong payload mismatch: got %d bytes", len(pong))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no pong received")
	}
	clientConn.Close()
}

var gotPong = make(chan []byte, 1)
