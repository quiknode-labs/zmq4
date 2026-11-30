// Copyright 2018 The go-zeromq Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package zmq4

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestPushRoundRobin(t *testing.T) {
	ep := must(EndPoint("tcp"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	push := NewPush(ctx).(*pushSocket)
	defer push.Close()
	if err := push.Listen(ep); err != nil {
		t.Fatalf("listen: %v", err)
	}

	pull0 := NewPull(ctx)
	defer pull0.Close()
	if err := pull0.Dial(ep); err != nil {
		t.Fatalf("dial pull0: %v", err)
	}
	pull1 := NewPull(ctx)
	defer pull1.Close()
	if err := pull1.Dial(ep); err != nil {
		t.Fatalf("dial pull1: %v", err)
	}
	waitPushPeers(t, push, 2)

	payloads := [][]byte{[]byte("0"), []byte("1"), []byte("2"), []byte("3")}
	for _, p := range payloads {
		if err := push.Send(NewMsg(p)); err != nil {
			t.Fatalf("send %q: %v", p, err)
		}
	}

	got0 := recvPayloads(t, pull0, 2)
	got1 := recvPayloads(t, pull1, 2)
	if !bytes.Equal(bytes.Join(got0, nil), []byte("02")) {
		t.Fatalf("pull0 got %q, want 02", bytes.Join(got0, nil))
	}
	if !bytes.Equal(bytes.Join(got1, nil), []byte("13")) {
		t.Fatalf("pull1 got %q, want 13", bytes.Join(got1, nil))
	}
}

func TestPushBlocksUntilPeer(t *testing.T) {
	w := newPushWriter()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- w.write(ctx, NewMsg([]byte("x")))
	}()

	select {
	case err := <-done:
		t.Fatalf("send returned before a peer connected: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	c := &captureConn{}
	w.addConn(&Conn{rw: c, sec: nullSecurity{}})

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("send: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("send still blocked after a peer connected")
	}
	if !bytes.Contains(c.Bytes(), []byte("x")) {
		t.Fatalf("peer got %q, want x", c.Bytes())
	}

	w.rmConn(w.ws[0])
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer waitCancel()
	err := w.write(waitCtx, NewMsg([]byte("y")))
	if err != context.DeadlineExceeded {
		t.Fatalf("send with no peers: got %v, want deadline exceeded", err)
	}
	if bytes.Contains(c.Bytes(), []byte("y")) {
		t.Fatal("message was sent with no peers")
	}
}

func TestPushRoundRobinSkipsRemovedPeer(t *testing.T) {
	w := newPushWriter()
	c0 := &captureConn{}
	c1 := &captureConn{}
	c2 := &captureConn{}
	p0 := &Conn{rw: c0, sec: nullSecurity{}}
	p1 := &Conn{rw: c1, sec: nullSecurity{}}
	p2 := &Conn{rw: c2, sec: nullSecurity{}}
	w.addConn(p0)
	w.addConn(p1)
	w.addConn(p2)

	ctx := context.Background()
	if err := w.write(ctx, NewMsg([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	w.rmConn(p0)
	if err := w.write(ctx, NewMsg([]byte("b"))); err != nil {
		t.Fatal(err)
	}
	if err := w.write(ctx, NewMsg([]byte("c"))); err != nil {
		t.Fatal(err)
	}

	if got := c0.Bytes(); !bytes.Contains(got, []byte("a")) || bytes.Contains(got, []byte("b")) {
		t.Fatalf("first peer got %q", got)
	}
	if got := c1.Bytes(); !bytes.Contains(got, []byte("b")) {
		t.Fatalf("second peer got %q, want b", got)
	}
	if got := c2.Bytes(); !bytes.Contains(got, []byte("c")) {
		t.Fatalf("third peer got %q, want c", got)
	}
}

func waitPushPeers(t *testing.T, push *pushSocket, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		push.sck.mu.RLock()
		got := len(push.sck.conns)
		push.sck.mu.RUnlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("connected peers = %d, want %d", got, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func recvPayloads(t *testing.T, sck Socket, n int) [][]byte {
	t.Helper()
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		msg, err := sck.Recv()
		if err != nil {
			t.Fatalf("recv: %v", err)
		}
		if len(msg.Frames) != 1 {
			t.Fatalf("frames = %d, want 1", len(msg.Frames))
		}
		out = append(out, append([]byte(nil), msg.Frames[0]...))
	}
	return out
}

type captureConn struct {
	buf bytes.Buffer
}

func (c *captureConn) Bytes() []byte { return c.buf.Bytes() }

func (c *captureConn) Read(p []byte) (int, error)  { return 0, net.ErrClosed }
func (c *captureConn) Write(p []byte) (int, error) { return c.buf.Write(p) }
func (c *captureConn) Close() error                { return nil }
func (c *captureConn) LocalAddr() net.Addr         { return nil }
func (c *captureConn) RemoteAddr() net.Addr        { return nil }
func (c *captureConn) SetDeadline(time.Time) error { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }
