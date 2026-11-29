package tunnel

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
)

func TestRejectPageLanguage(t *testing.T) {
	cases := map[string]string{
		"zh-CN,zh;q=0.9":          "zh-Hans",
		"zh-TW,zh;q=0.8":          "zh-Hant",
		"zh-HK":                   "zh-Hant",
		"en-US,en;q=0.9":          "en",
		"fr-CH,fr;q=0.9,en;q=0.8": "en",
		"":                        "en",
		"zh":                      "zh-Hans",
	}
	for accept, want := range cases {
		if got := rejectPageLanguage(accept); got != want {
			t.Errorf("rejectPageLanguage(%q) = %q, want %q", accept, got, want)
		}
	}
}

func TestRejectPageResponseShape(t *testing.T) {
	page := rejectPages()["zh-Hans"]
	if !bytes.HasPrefix(page, []byte("HTTP/1.1 403 Forbidden\r\n")) {
		t.Error("missing 403 status line")
	}
	if !bytes.Contains(page, []byte("Content-Length: ")) {
		t.Error("missing Content-Length")
	}
	if !bytes.Contains(page, []byte("已拦截")) {
		t.Error("missing zh-Hans body copy")
	}
}

// loopbackPair: TCP loopback 返回 (client, server 侧 BufferedConn)——内核缓冲避免 net.Pipe 写阻塞死锁
func loopbackPair(t *testing.T) (net.Conn, *N.BufferedConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		conn *N.BufferedConn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- accepted{nil, err}
			return
		}
		ch <- accepted{N.NewBufferedConn(c), nil}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	got := <-ch
	if got.err != nil {
		client.Close()
		t.Fatal(got.err)
	}
	return client, got.conn
}

// TestAnswerRejectWithPageHTTP: HTTP 请求(zh-CN)应回 403 拦截页
func TestAnswerRejectWithPageHTTP(t *testing.T) {
	client, conn := loopbackPair(t)
	defer client.Close()
	defer conn.Close()
	go func() {
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\nHost: ad.example.com\r\nAccept-Language: zh-CN,zh;q=0.9\r\n\r\n"))
	}()
	peek := &sync.Mutex{}
	if !answerRejectWithPage(conn, peek) {
		t.Fatal("expected HTTP request to be answered with reject page")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(client)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains([]byte(status), []byte("403")) {
		t.Errorf("unexpected status line: %q", status)
	}
	resp := make([]byte, 4096)
	page := rejectPages()["zh-Hans"]
	n, err := io.ReadFull(reader, resp[:len(page)-len(status)])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp[:n], []byte("已拦截")) {
		t.Errorf("response body missing zh-Hans copy: %q", resp[:n])
	}
}

// TestAnswerRejectWithPageNonHTTP: 非 HTTP 流量(TLS)应返回 false
func TestAnswerRejectWithPageNonHTTP(t *testing.T) {
	client, conn := loopbackPair(t)
	defer client.Close()
	defer conn.Close()
	go func() {
		_, _ = client.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x01})
	}()
	peek := &sync.Mutex{}
	if answerRejectWithPage(conn, peek) {
		t.Error("non-HTTP traffic should not be answered with reject page")
	}
}
