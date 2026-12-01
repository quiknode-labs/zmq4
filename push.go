// Copyright 2018 The go-zeromq Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package zmq4

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	errgrp "github.com/quiknode-labs/zmq4/internal/errgroup"
)

// NewPush returns a new PUSH ZeroMQ socket.
// The returned socket value is initially unbound.
func NewPush(ctx context.Context, opts ...Option) Socket {
	push := &pushSocket{newSocket(ctx, Push, opts...)}
	push.sck.r = nil
	w := newPushWriter()
	w.timeout = push.sck.timeout
	push.sck.w = w
	return push
}

// pushSocket is a PUSH ZeroMQ socket.
type pushSocket struct {
	sck *socket
}

// Close closes the open Socket
func (push *pushSocket) Close() error {
	return push.sck.Close()
}

// Send puts the message on the outbound send queue.
// Send blocks until the message can be queued or the send deadline expires.
func (push *pushSocket) Send(msg Msg) error {
	return push.sck.Send(msg)
}

// SendMulti puts the message on the outbound send queue.
// SendMulti blocks until the message can be queued or the send deadline expires.
// The message will be sent as a multipart message.
func (push *pushSocket) SendMulti(msg Msg) error {
	return push.sck.SendMulti(msg)
}

// Recv receives a complete message.
func (*pushSocket) Recv() (Msg, error) {
	return Msg{}, fmt.Errorf("zmq4: PUSH sockets can't recv messages")
}

// Listen connects a local endpoint to the Socket.
func (push *pushSocket) Listen(ep string) error {
	return push.sck.Listen(ep)
}

// Dial connects a remote endpoint to the Socket.
func (push *pushSocket) Dial(ep string) error {
	return push.sck.Dial(ep)
}

// Type returns the type of this Socket (PUB, SUB, ...)
func (push *pushSocket) Type() SocketType {
	return push.sck.Type()
}

// Addr returns the listener's address.
// Addr returns nil if the socket isn't a listener.
func (push *pushSocket) Addr() net.Addr {
	return push.sck.Addr()
}

// GetOption is used to retrieve an option for a socket.
func (push *pushSocket) GetOption(name string) (interface{}, error) {
	return push.sck.GetOption(name)
}

// SetOption is used to set an option for a socket.
func (push *pushSocket) SetOption(name string, value interface{}) error {
	return push.sck.SetOption(name, value)
}

// pushWriter sends each message to one peer, rotating through the peers.
// A send waits while no peer is connected.
type pushWriter struct {
	mu      sync.Mutex
	cond    *sync.Cond
	ws      []*Conn
	next    int
	timeout time.Duration
}

func newPushWriter() *pushWriter {
	w := &pushWriter{}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *pushWriter) Close() error {
	w.mu.Lock()
	var err error
	for _, c := range w.ws {
		e := c.Close()
		if e != nil && err == nil {
			err = e
		}
	}
	w.ws = nil
	w.next = 0
	w.mu.Unlock()
	return err
}

func (w *pushWriter) addConn(c *Conn) {
	w.mu.Lock()
	w.ws = append(w.ws, c)
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *pushWriter) rmConn(c *Conn) {
	w.mu.Lock()
	defer w.mu.Unlock()

	for i := range w.ws {
		if w.ws[i] != c {
			continue
		}
		w.ws = append(w.ws[:i], w.ws[i+1:]...)
		if len(w.ws) == 0 {
			w.next = 0
			return
		}
		// A peer before next slid the chosen peer down one slot.
		if w.next > i {
			w.next--
		}
		if w.next >= len(w.ws) {
			w.next = 0
		}
		return
	}
}

func (w *pushWriter) write(ctx context.Context, msg Msg) error {
	peer, err := w.readyPeer(ctx)
	if err != nil {
		return err
	}

	grp, _ := errgrp.WithContext(ctx)
	grp.Go(func() error {
		return peer.SendMsg(msg)
	})
	return grp.Wait()
}

// readyPeer returns the next peer, waiting until one is connected, ctx ends,
// or the send timeout elapses. The timeout is os.ErrDeadlineExceeded.
// A blocked write on the returned peer uses SetWriteDeadline.
func (w *pushWriter) readyPeer(ctx context.Context) (*Conn, error) {
	stop := context.AfterFunc(ctx, func() {
		w.mu.Lock()
		w.cond.Broadcast()
		w.mu.Unlock()
	})
	defer stop()

	timedOut := false
	if w.timeout > 0 {
		timer := time.AfterFunc(w.timeout, func() {
			w.mu.Lock()
			timedOut = true
			w.cond.Broadcast()
			w.mu.Unlock()
		})
		defer timer.Stop()
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	for len(w.ws) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if timedOut {
			return nil, os.ErrDeadlineExceeded
		}
		w.cond.Wait()
	}
	n := len(w.ws)
	if w.next >= n {
		w.next = 0
	}
	peer := w.ws[w.next]
	w.next++
	if w.next >= n {
		w.next = 0
	}
	return peer, nil
}

var (
	_ Socket = (*pushSocket)(nil)
	_ wpool  = (*pushWriter)(nil)
)
