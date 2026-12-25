// Package receive accepts syslog over the network from devices that cannot run an agent.
package receive

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"yamori/internal/event"
	"yamori/internal/parse"
)

const (
	maxMessage  = 64 << 10
	maxConns    = 512
	maxPerPeer  = 32
	maxSenders  = 1000
	maxRefused  = 50
	maxNames    = 500
	batchSize   = 1000
	batchWait   = 100 * time.Millisecond
	waiting     = 20_000 // messages held for the pipeline
	reportEvery = time.Minute
)

// Config says where to listen and whom to believe. Syslog has no sign-in, so the sender's
// address is all there is to decide by.
type Config struct {
	Addr    string // UDP and TCP
	TLSAddr string // TCP with TLS
	TLS     *tls.Config
	Allow   []netip.Prefix
}

// Sender is one device, or an address that was refused.
type Sender struct {
	Address  string    `json:"address"`
	Host     string    `json:"host"` // the name it last gave itself
	Allowed  bool      `json:"allowed"`
	Messages int64     `json:"messages"`
	Last     time.Time `json:"last"`
}

// Receiver listens until Close.
type Receiver struct {
	cfg     Config
	submit  func([]*event.Event) error
	in      chan *event.Event
	lost    atomic.Int64
	ctx     context.Context
	stop    context.CancelFunc
	readers sync.WaitGroup
	done    chan struct{}
	udp     net.PacketConn
	tcp     []net.Listener

	mu        sync.Mutex
	senders   map[netip.Addr]*Sender
	refused   int
	names     map[netip.Addr]map[string]bool // used by each sender since namesFrom
	namesFrom time.Time
	conns     map[net.Conn]netip.Addr
}

// Listen opens the sockets. submit hands events to the pipeline; an error means that it has
// no room at the moment.
func Listen(cfg Config, submit func([]*event.Event) error) (*Receiver, error) {
	r := &Receiver{cfg: cfg, submit: submit, in: make(chan *event.Event, waiting), done: make(chan struct{}),
		senders: map[netip.Addr]*Sender{}, conns: map[net.Conn]netip.Addr{}}
	r.ctx, r.stop = context.WithCancel(context.Background())
	err := r.open()
	if err != nil {
		r.closeSockets()
		r.stop()
		return nil, err
	}
	if r.udp != nil {
		r.readers.Go(r.packets)
	}
	for _, l := range r.tcp {
		r.readers.Go(func() { r.accept(l) })
	}
	go r.forward()
	return r, nil
}

func (r *Receiver) open() error {
	if r.cfg.Addr != "" {
		l, err := net.Listen("tcp", r.cfg.Addr)
		if err != nil {
			return err
		}
		r.tcp = append(r.tcp, l)
		if r.udp, err = net.ListenPacket("udp", l.Addr().String()); err != nil {
			return err
		}
		if err := r.udp.(*net.UDPConn).SetReadBuffer(4 << 20); err != nil {
			slog.Warn("small buffer for UDP syslog, bursts may be lost", "err", err)
		}
	}
	if r.cfg.TLSAddr != "" {
		l, err := tls.Listen("tcp", r.cfg.TLSAddr, r.cfg.TLS)
		if err != nil {
			return err
		}
		r.tcp = append(r.tcp, l)
	}
	return nil
}

func (r *Receiver) closeSockets() {
	if r.udp != nil {
		r.udp.Close()
	}
	for _, l := range r.tcp {
		l.Close()
	}
}

// Close stops listening and hands over everything that was already received.
func (r *Receiver) Close() {
	r.stop()
	r.closeSockets()
	r.mu.Lock()
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	r.readers.Wait()
	close(r.in)
	<-r.done
}

// Addrs lists the listening addresses.
func (r *Receiver) Addrs() []string {
	var out []string
	if r.udp != nil {
		out = append(out, "udp "+r.udp.LocalAddr().String(), "tcp "+r.tcp[0].Addr().String())
	}
	if r.cfg.TLSAddr != "" {
		out = append(out, "tls "+r.tcp[len(r.tcp)-1].Addr().String())
	}
	return out
}

// Lost counts messages that were received but had to be dropped.
func (r *Receiver) Lost() int64 { return r.lost.Load() }

// Senders returns devices and refused addresses, the most recent first.
func (r *Receiver) Senders() []Sender {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Sender, 0, len(r.senders))
	for _, s := range r.senders {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b Sender) int { return b.Last.Compare(a.Last) })
	return out
}

// admit decides whether an address may send, and notes refused ones so that an administrator
// can see why a device is missing. Both lists are bounded, since UDP addresses can be forged.
func (r *Receiver) admit(ip netip.Addr) bool {
	ok := slices.ContainsFunc(r.cfg.Allow, func(p netip.Prefix) bool { return p.Contains(ip) })
	if !ok {
		r.note(ip, "", false)
	}
	return ok
}

func (r *Receiver) note(ip netip.Addr, host string, allowed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.senders[ip]
	if s == nil {
		if allowed && len(r.senders)-r.refused >= maxSenders || !allowed && r.refused >= maxRefused {
			return
		}
		if !allowed {
			r.refused++
		}
		s = &Sender{Address: ip.String(), Allowed: allowed}
		r.senders[ip] = s
	}
	s.Messages++
	s.Last = time.Now().UTC()
	if host != "" {
		s.Host = host[:min(len(host), 255)]
	}
}

// known limits how many machines one sender can add to the list of machines, since it chooses
// the names itself. A relay for many machines stays far below that.
func (r *Receiver) known(ip netip.Addr, host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now(); now.Sub(r.namesFrom) > 24*time.Hour {
		r.names, r.namesFrom = map[netip.Addr]map[string]bool{}, now
	}
	names := r.names[ip]
	if names == nil {
		if len(r.names) >= maxSenders {
			return false
		}
		names = map[string]bool{}
		r.names[ip] = names
	}
	if !names[host] && len(names) >= maxNames {
		return false
	}
	names[host] = true
	return true
}

func peer(a net.Addr) netip.Addr {
	p, _ := netip.ParseAddrPort(a.String())
	return p.Addr().Unmap().WithZone("")
}

// read turns one message into an event. ok is false for empty messages.
func (r *Receiver) read(msg []byte, ip netip.Addr) (*event.Event, bool) {
	now, line := time.Now(), strings.TrimRight(string(msg), "\r\n\x00")
	line = strings.ReplaceAll(line, "\n", " ") // one message is one record, as in a log file
	ev, err := parse.Line("network", line, now)
	if errors.Is(err, parse.ErrEmpty) {
		return nil, false
	}
	if err != nil {
		ev = parse.Raw(line, "network", err, now)
	}
	r.note(ip, ev.Host, true)
	if ev.Host == "" {
		ev.Host = ip.String()
	} else if !r.known(ip, ev.Host) {
		ev.Fields["claimed_host"], ev.Host = ev.Host, ip.String()
	}
	// Where it came from is set here and never taken from the message.
	ev.Fields["agent"] = "syslog/" + ip.String()
	return ev, true
}

func (r *Receiver) packets() {
	buf := make([]byte, maxMessage)
	for {
		n, from, err := r.udp.ReadFrom(buf)
		if r.ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("UDP syslog", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ip := peer(from)
		if !r.admit(ip) {
			continue
		}
		if ev, ok := r.read(buf[:n], ip); ok {
			select {
			case r.in <- ev:
			default: // UDP cannot tell the sender to wait
				r.lost.Add(1)
			}
		}
	}
}

func (r *Receiver) accept(l net.Listener) {
	for {
		c, err := l.Accept()
		if r.ctx.Err() != nil {
			if err == nil {
				c.Close()
			}
			return
		}
		if err != nil {
			slog.Warn("TCP syslog", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ip := peer(c.RemoteAddr())
		if !r.admit(ip) || !r.enter(c, ip) {
			c.Close()
			continue
		}
		r.readers.Go(func() {
			defer r.leave(c)
			if err := r.stream(c, ip); err != nil && r.ctx.Err() == nil {
				slog.Warn("syslog connection ended", "from", ip, "err", err)
			}
		})
	}
}

func (r *Receiver) enter(c net.Conn, ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	same := 0
	for _, other := range r.conns {
		if other == ip {
			same++
		}
	}
	if r.ctx.Err() != nil || len(r.conns) >= maxConns || same >= maxPerPeer {
		return false
	}
	r.conns[c] = ip
	return true
}

func (r *Receiver) leave(c net.Conn) {
	c.Close()
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

var errFraming = errors.New("message length is not valid")

// stream reads both framings of RFC 6587: a length in front of each message, or one message
// per line. Idle connections stay open, because quiet devices are normal.
func (r *Receiver) stream(c net.Conn, ip netip.Addr) error {
	if t, ok := c.(*tls.Conn); ok {
		ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
		err := t.HandshakeContext(ctx)
		cancel()
		if err != nil {
			return err
		}
	}
	br := bufio.NewReaderSize(c, maxMessage)
	for {
		msg, err := next(br)
		if len(msg) > 0 {
			if ev, ok := r.read(msg, ip); ok {
				select {
				case r.in <- ev: // when full, reading pauses and TCP slows the sender down
				case <-r.ctx.Done():
					r.lost.Add(1)
					return nil
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

func next(br *bufio.Reader) ([]byte, error) {
	b, err := br.Peek(1)
	if err != nil {
		return nil, err
	}
	if b[0] >= '1' && b[0] <= '9' {
		if n, digits := length(br); n > maxMessage {
			return nil, errFraming
		} else if n > 0 {
			br.Discard(digits + 1)
			msg := make([]byte, n)
			got, err := io.ReadFull(br, msg)
			return msg[:got], err
		}
	}
	line, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return line, err
	}
	line = slices.Clone(line) // keep the start of an oversized line and skip the rest
	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = br.ReadSlice('\n')
	}
	return line, err
}

// length reads a length in front of a message without consuming it. A number alone does not
// make one: devices that send no priority begin with a date or a counter. After a length comes
// a space and the "<" of the message.
func length(br *bufio.Reader) (n, digits int) {
	for i := 1; i <= 12; i++ {
		b, err := br.Peek(i)
		if err != nil {
			return 0, 0
		}
		if c := b[i-1]; c == ' ' {
			if b, err = br.Peek(i + 1); err != nil || b[i] != '<' {
				return 0, 0
			}
			return n, i - 1
		} else if c < '0' || c > '9' {
			return 0, 0
		}
		n = n*10 + int(b[i-1]-'0')
	}
	return 0, 0
}

// forward collects messages into batches and waits when the pipeline is full.
func (r *Receiver) forward() {
	defer close(r.done)
	report := time.NewTicker(reportEvery)
	defer report.Stop()
	var reported int64
	for {
		var batch []*event.Event
		select {
		case ev, ok := <-r.in:
			if !ok {
				return
			}
			batch = append(batch, ev)
		case <-report.C:
			if lost := r.lost.Load(); lost > reported && r.submit([]*event.Event{lostEvent(lost - reported)}) == nil {
				reported = lost
			}
			continue
		}
		timeout := time.After(batchWait)
	fill:
		for len(batch) < batchSize {
			select {
			case ev, ok := <-r.in:
				if !ok {
					break fill
				}
				batch = append(batch, ev)
			case <-timeout:
				break fill
			}
		}
		r.deliver(batch)
	}
}

func (r *Receiver) deliver(batch []*event.Event) {
	var closing time.Time
	for r.submit(batch) != nil {
		if r.ctx.Err() != nil {
			if closing.IsZero() {
				closing = time.Now()
			} else if time.Since(closing) > 3*time.Second {
				r.lost.Add(int64(len(batch)))
				slog.Error("received syslog messages not stored", "messages", len(batch))
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func lostEvent(n int64) *event.Event {
	now := time.Now().UTC()
	return &event.Event{ID: event.NewID(), Time: now, Received: now, Host: "yamori", Message: strconv.FormatInt(n, 10) + " syslog messages were lost because they arrived faster than they could be stored",
		Source: event.LogSource{Product: "yamori", Service: "syslog"}, Fields: map[string]any{"outcome": "lost", "count": n, "host": "yamori"}}
}
