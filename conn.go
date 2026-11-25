// Copyright 2018 The go-zeromq Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package zmq4

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// readBufSize is the read-ahead buffer on each connection. Small ZMTP
	// frames otherwise cost a syscall per header and another per body.
	readBufSize = 8192

	// coalesceMax is the largest frame group copied into one Write.
	// Larger payloads are gathered with writev so the body is not copied.
	coalesceMax = 2048

	cipherPoolMax = 64 << 10
)

var coalescePool = sync.Pool{
	New: func() any {
		return &byteBox{b: make([]byte, coalesceMax)}
	},
}

var cipherPool = sync.Pool{
	New: func() any {
		return &cipherBox{b: make([]byte, 4096)}
	},
}

type byteBox struct{ b []byte }

type cipherBox struct{ b []byte }

func getCoalesce(n int) (*byteBox, []byte) {
	if n > coalesceMax {
		return nil, make([]byte, n)
	}
	box := coalescePool.Get().(*byteBox)
	if cap(box.b) < n {
		box.b = make([]byte, coalesceMax)
	}
	return box, box.b[:n]
}

func getCipher(n int) (*cipherBox, []byte) {
	if n > cipherPoolMax {
		return nil, make([]byte, n)
	}
	box := cipherPool.Get().(*cipherBox)
	if cap(box.b) < n {
		box.b = make([]byte, n)
	}
	return box, box.b[:n]
}

var ErrClosedConn = errors.New("zmq4: read/write on closed connection")

// Conn implements the ZeroMQ Message Transport Protocol as defined
// in https://rfc.zeromq.org/spec:23/ZMTP/.
type Conn struct {
	typ    SocketType
	id     SocketIdentity
	rw     net.Conn
	rd     *bufio.Reader
	sec    Security
	enc    SecurityEncryption // nil unless sec encrypts frames
	Server bool
	Meta   Metadata
	Peer   struct {
		Server   bool
		Meta     Metadata
		NonceIdx uint64
	}

	wmu    sync.Mutex // serializes writes; frame bytes must not interleave
	mu     sync.RWMutex
	topics topicSet // subscribed topic prefixes

	// hdrScratch holds the 9-byte header for a single-frame writev so the
	// header does not allocate. Multipart writes use their own buffer.
	hdrScratch [9]byte

	closed         int32
	onCloseErrorCB func(c *Conn)

	NonceIdx  uint64
	SharedKey *[32]byte
}

func (c *Conn) Close() error {
	return c.rw.Close()
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.Closed() {
		return 0, ErrClosedConn
	}
	n, err := io.ReadFull(c.ioReader(), p)
	c.checkIO(err)
	return n, err
}

func (c *Conn) ioReader() io.Reader {
	if c.rd != nil {
		return c.rd
	}
	return c.rw
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.Closed() {
		return 0, ErrClosedConn
	}
	n, err := c.rw.Write(p)
	c.checkIO(err)
	return n, err
}

func (c *Conn) LocalAddr() net.Addr {
	return c.rw.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.rw.RemoteAddr()
}

// Open opens a ZMTP connection over rw with the given security, socket type and identity.
// An optional onCloseErrorCB can be provided to inform the caller when this Conn is closed.
// Open performs a complete ZMTP handshake.
func Open(rw net.Conn, sec Security, sockType SocketType, sockID SocketIdentity, server bool, onCloseErrorCB func(c *Conn)) (*Conn, error) {
	if rw == nil {
		return nil, fmt.Errorf("zmq4: invalid nil read-writer")
	}

	if sec == nil {
		return nil, fmt.Errorf("zmq4: invalid nil security")
	}

	conn := &Conn{
		typ:            sockType,
		id:             sockID,
		rw:             rw,
		rd:             bufio.NewReaderSize(rw, readBufSize),
		sec:            sec,
		Server:         server,
		Meta:           make(Metadata),
		onCloseErrorCB: onCloseErrorCB,
	}
	if enc, ok := sec.(SecurityEncryption); ok {
		conn.enc = enc
	}
	conn.Meta[sysSockType] = string(conn.typ)
	conn.Meta[sysSockID] = conn.id.String()
	conn.Peer.Meta = make(Metadata)

	err := conn.init()
	if err != nil {
		return nil, fmt.Errorf("zmq4: could not initialize ZMTP connection: %w", err)
	}

	return conn, nil
}

// init performs a ZMTP handshake over an io.ReadWriter
func (conn *Conn) init() error {
	var err error

	err = conn.greet()
	if err != nil {
		return fmt.Errorf("zmq4: could not exchange greetings: %w", err)
	}

	err = conn.sec.Handshake(conn, conn.Server)
	if err != nil {
		return fmt.Errorf("zmq4: could not perform security handshake: %w", err)
	}

	peer := SocketType(conn.Peer.Meta[sysSockType])
	if !peer.IsCompatible(conn.typ) {
		return fmt.Errorf("zmq4: peer=%q not compatible with %q", peer, conn.typ)
	}

	// FIXME(sbinet): if security mechanism does not define a client/server
	// topology, enforce that p.server == p.peer.server == 0
	// as per:
	//  https://rfc.zeromq.org/spec:23/ZMTP/#topology

	return nil
}

func (conn *Conn) greet() error {
	var err error
	send := greeting{Version: defaultVersion}
	send.Sig.Header = sigHeader
	send.Sig.Footer = sigFooter
	kind := string(conn.sec.Type())
	if len(kind) > len(send.Mechanism) {
		return errSecMech
	}
	copy(send.Mechanism[:], kind)

	err = send.write(conn.rw)
	if err != nil {
		conn.checkIO(err)
		return fmt.Errorf("zmq4: could not send greeting: %w", err)
	}

	var recv greeting
	err = recv.read(conn.ioReader())
	if err != nil {
		conn.checkIO(err)
		return fmt.Errorf("zmq4: could not recv greeting: %w", err)
	}

	peerKind := asString(recv.Mechanism[:])
	if peerKind != kind {
		return errBadSec
	}

	conn.Peer.Server, err = asBool(recv.Server)
	if err != nil {
		return fmt.Errorf("zmq4: could not get peer server flag: %w", err)
	}

	return nil
}

// SendCmd sends a ZMTP command over the wire.
func (c *Conn) SendCmd(name string, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.Closed() {
		return ErrClosedConn
	}
	cmd := Cmd{Name: name, Body: body}
	buf, err := cmd.marshalZMTP()
	if err != nil {
		return err
	}
	return c.writeOne(true, buf, false)
}

// SendMsg sends a ZMTP message over the wire.
func (c *Conn) SendMsg(msg Msg) error {
	return c.sendMsg(msg, time.Time{})
}

// sendMsg writes msg, returning context.DeadlineExceeded when deadline is set
// and the socket write times out. deadline's zero value waits without a timeout.
func (c *Conn) sendMsg(msg Msg, deadline time.Time) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.Closed() {
		return ErrClosedConn
	}
	stop := c.armWriteDeadline(deadline)
	defer stop()
	err := c.writeFrames(msg.Frames)
	if err != nil && !deadline.IsZero() && isNetTimeout(err) {
		return context.DeadlineExceeded
	}
	return err
}

// sendMsgs writes msgs in one gather when there is more than one.
// The caller filters subscriptions; each message keeps its own MORE bits.
func (c *Conn) sendMsgs(msgs []Msg) error {
	if len(msgs) == 0 {
		return nil
	}
	if len(msgs) == 1 {
		return c.SendMsg(msgs[0])
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.Closed() {
		return ErrClosedConn
	}
	n := 0
	for i := range msgs {
		n += len(msgs[i].Frames)
	}
	if n == 0 {
		return nil
	}
	bodies := make([][]byte, 0, n)
	flags := make([]byte, 0, n)
	for i := range msgs {
		frames := msgs[i].Frames
		nf := len(frames)
		for j, frame := range frames {
			body, fl, err := c.prepare(false, frame, j < nf-1)
			if err != nil {
				return err
			}
			bodies = append(bodies, body)
			flags = append(flags, fl)
		}
	}
	return c.writePrepared(bodies, flags)
}

func (c *Conn) armWriteDeadline(deadline time.Time) func() {
	if deadline.IsZero() || c.rw == nil {
		return func() {}
	}
	_ = c.rw.SetWriteDeadline(deadline)
	return func() { _ = c.rw.SetWriteDeadline(time.Time{}) }
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// RecvMsg receives a ZMTP message from the wire.
func (c *Conn) RecvMsg() (Msg, error) {
	if c.Closed() {
		return Msg{}, ErrClosedConn
	}
	msg := c.read()
	if msg.err != nil {
		return msg, fmt.Errorf("zmq4: could not read recv msg: %w", msg.err)
	}

	if !msg.isCmd() {
		return msg, nil
	}

	switch len(msg.Frames) {
	case 0:
		msg.err = fmt.Errorf("zmq4: empty command")
		return msg, msg.err
	case 1:
		// ok
	default:
		msg.err = fmt.Errorf("zmq4: invalid length command")
		return msg, msg.err
	}

	var cmd Cmd
	msg.err = cmd.unmarshalZMTP(msg.Frames[0])
	if msg.err != nil {
		return msg, fmt.Errorf("zmq4: could not unmarshal ZMTP recv msg: %w", msg.err)
	}

	switch cmd.Name {
	case CmdPing:
		// send back a PONG immediately.
		msg.err = c.SendCmd(CmdPong, nil)
		if msg.err != nil {
			return msg, msg.err
		}
	}

	switch len(cmd.Body) {
	case 0:
		msg.Frames = nil
	default:
		msg.Frames = msg.Frames[:1]
		msg.Frames[0] = cmd.Body
	}
	return msg, nil
}

func (c *Conn) RecvCmd() (Cmd, error) {
	var cmd Cmd

	if c.Closed() {
		return cmd, ErrClosedConn
	}

	msg := c.read()
	if msg.err != nil {
		return cmd, fmt.Errorf("zmq4: could not read recv cmd: %w", msg.err)
	}

	if !msg.isCmd() {
		return cmd, ErrBadFrame
	}

	switch len(msg.Frames) {
	case 0:
		msg.err = fmt.Errorf("zmq4: empty command")
		return cmd, msg.err
	case 1:
		// ok
	default:
		msg.err = fmt.Errorf("zmq4: invalid length command")
		return cmd, msg.err
	}

	err := cmd.unmarshalZMTP(msg.Frames[0])
	if err != nil {
		return cmd, fmt.Errorf("zmq4: could not unmarshal ZMTP recv cmd: %w", err)
	}

	return cmd, nil
}

func (c *Conn) writeFrames(frames [][]byte) error {
	switch len(frames) {
	case 0:
		return nil
	case 1:
		return c.writeOne(false, frames[0], false)
	default:
		bodies := make([][]byte, len(frames))
		flags := make([]byte, len(frames))
		for i, frame := range frames {
			body, fl, err := c.prepare(false, frame, i < len(frames)-1)
			if err != nil {
				return err
			}
			bodies[i] = body
			flags[i] = fl
		}
		return c.writePrepared(bodies, flags)
	}
}

// prepare applies CURVE sealing and the ZMTP flag bits for one frame.
// Encrypted frames carry MORE inside the box, not on the outer header.
func (c *Conn) prepare(isCommand bool, body []byte, more bool) ([]byte, byte, error) {
	var flag byte
	if c.enc != nil && !isCommand {
		out, err := c.enc.Encrypt(c, body, more)
		if err != nil {
			c.checkIO(err)
			return nil, 0, err
		}
		body = out
	} else if more {
		flag ^= hasMoreBitFlag
	}
	if len(body) > 255 {
		flag ^= isLongBitFlag
	}
	if isCommand {
		flag ^= isCommandBitFlag
	}
	return body, flag, nil
}

func (c *Conn) writeOne(isCommand bool, frame []byte, more bool) error {
	body, fl, err := c.prepare(isCommand, frame, more)
	if err != nil {
		return err
	}
	hlen := encodeHeaderInto(c.hdrScratch[:], fl, len(body))
	total := hlen + len(body)
	if total <= coalesceMax {
		box, buf := getCoalesce(total)
		copy(buf, c.hdrScratch[:hlen])
		copy(buf[hlen:], body)
		err = writeFull(c.rw, buf)
		if box != nil {
			coalescePool.Put(box)
		}
		c.checkIO(err)
		return err
	}
	bufs := net.Buffers{c.hdrScratch[:hlen], body}
	_, err = bufs.WriteTo(c.rw)
	c.checkIO(err)
	return err
}

func (c *Conn) writePrepared(bodies [][]byte, flags []byte) error {
	total := 0
	for _, body := range bodies {
		if len(body) > 255 {
			total += 9
		} else {
			total += 2
		}
		total += len(body)
	}
	if total <= coalesceMax {
		box, buf := getCoalesce(total)
		off := 0
		for i, body := range bodies {
			off += encodeHeaderInto(buf[off:], flags[i], len(body))
			off += copy(buf[off:], body)
		}
		err := writeFull(c.rw, buf[:off])
		if box != nil {
			coalescePool.Put(box)
		}
		c.checkIO(err)
		return err
	}

	hdrs := make([]byte, len(bodies)*9)
	bufs := make(net.Buffers, 0, len(bodies)*2)
	base := 0
	for i, body := range bodies {
		n := encodeHeaderInto(hdrs[base:base+9], flags[i], len(body))
		bufs = append(bufs, hdrs[base:base+n])
		base += 9
		if len(body) > 0 {
			bufs = append(bufs, body)
		}
	}
	_, err := bufs.WriteTo(c.rw)
	c.checkIO(err)
	return err
}

func encodeHeaderInto(dst []byte, flag byte, size int) int {
	dst[0] = flag
	if size > 255 {
		binary.BigEndian.PutUint64(dst[1:9], uint64(size))
		return 9
	}
	dst[1] = uint8(size)
	return 2
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// read returns the next ZMTP message. Frame bodies for encrypted peers are
// decrypted in place of the ciphertext, which is returned to a pool.
func (c *Conn) read() Msg {
	var (
		header  [2]byte
		longHdr [8]byte
		msg     Msg

		hasMore = true
		isCmd   = false
		rd      = c.ioReader()
	)

	for hasMore {
		_, msg.err = io.ReadFull(rd, header[:])
		if msg.err != nil {
			c.checkIO(msg.err)
			return msg
		}

		fl := flag(header[0])
		hasMore = fl.hasMore()
		isCmd = isCmd || fl.isCommand()

		size := uint64(header[1])
		if fl.isLong() {
			// Two header bytes are already consumed. The first length byte
			// is header[1]; the rest is the following seven bytes.
			longHdr[0] = header[1]
			_, msg.err = io.ReadFull(rd, longHdr[1:])
			if msg.err != nil {
				c.checkIO(msg.err)
				return msg
			}
			size = binary.BigEndian.Uint64(longHdr[:])
		}

		if size > uint64(maxInt64) {
			msg.err = errOverflow
			return msg
		}

		n := int(size)
		var (
			body   []byte
			pooled *cipherBox
		)
		// NULL and PLAIN return the body to the caller, so it cannot be pooled.
		// CURVE ciphertext is discarded after Decrypt.
		if c.enc != nil && !isCmd {
			pooled, body = getCipher(n)
		} else {
			body = make([]byte, n)
		}
		_, msg.err = io.ReadFull(rd, body)
		if msg.err != nil {
			if pooled != nil {
				cipherPool.Put(pooled)
			}
			c.checkIO(msg.err)
			return msg
		}

		if pooled != nil {
			plain, more, err := c.enc.Decrypt(c, body)
			cipherPool.Put(pooled)
			if err != nil {
				msg.err = err
				return msg
			}
			body = plain
			hasMore = more
		}
		if msg.Frames == nil {
			// Spare capacity lets ROUTER prepend the peer identity without
			// allocating a new frame slice for the common single-frame message.
			msg.Frames = make([][]byte, 0, 2)
		}
		msg.Frames = append(msg.Frames, body)
	}
	if isCmd {
		msg.Type = CmdMsg
	}
	return msg
}

func (conn *Conn) subscribe(msg Msg) {
	conn.mu.Lock()
	v := msg.Frames[0]
	k := v[1:]
	switch v[0] {
	case 0:
		conn.topics.remove(k)
	case 1:
		conn.topics.insert(k)
	}
	conn.mu.Unlock()
}

func (conn *Conn) subscribed(topic []byte) bool {
	conn.mu.RLock()
	defer conn.mu.RUnlock()
	return conn.topics.match(topic)
}

func (conn *Conn) SetClosed() {
	if wasClosed := atomic.CompareAndSwapInt32(&conn.closed, 0, 1); wasClosed {
		conn.notifyOnCloseError()
	}
}

func (conn *Conn) Closed() bool {
	return atomic.LoadInt32(&conn.closed) == 1
}

func (conn *Conn) checkIO(err error) {
	if err == nil {
		return
	}

	if err == io.EOF || errors.Is(err, io.EOF) {
		conn.SetClosed()
		return
	}

	var e net.Error
	if errors.As(err, &e); e != nil && !e.Timeout() {
		conn.SetClosed()
	}
}

func (conn *Conn) notifyOnCloseError() {
	if conn.onCloseErrorCB == nil {
		return
	}
	conn.onCloseErrorCB(conn)
}
