// Copyright 2018 The go-zeromq Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package zmq4

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pubWriterGoroutines counts live per-subscriber send loops.
func pubWriterGoroutines() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "pubMWriter).addConn.func")
}

func waitPubWriters(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := pubWriterGoroutines()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pub writer goroutines = %d, want %d", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPubCloseStopsSubscriberGoroutines(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func() Socket
	}{
		{"pub", func() Socket { return NewPub(context.Background()) }},
		{"xpub", func() Socket { return NewXPub(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sck := tc.new()
			var w *pubMWriter
			switch s := sck.(type) {
			case *pubSocket:
				w = s.sck.w.(*pubMWriter)
			case *xpubSocket:
				w = s.sck.w.(*pubMWriter)
			default:
				t.Fatalf("unexpected socket %T", sck)
			}

			w.addConn(&Conn{})
			w.addConn(&Conn{})
			waitPubWriters(t, 2)

			if err := sck.Close(); err != nil {
				t.Fatal(err)
			}
			waitPubWriters(t, 0)

			if err := w.write(context.Background(), NewMsgString("after-close")); err != nil {
				t.Fatal(err)
			}
			w.addConn(&Conn{})
			waitPubWriters(t, 0)
		})
	}
}
