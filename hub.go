package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const (
	codeTTL          = 10 * time.Minute
	maxCodeGuesses   = 20 // wrong guesses from all IPs before the code is replaced; the per-IP limit below does the real work
	maxWrongPerIP    = 5  // wrong codes one IP may send per ipWindow, so one attacker can't keep rotating A's code
	ipWindow         = 10 * time.Minute
	maxConnsPerIP    = 20  // open sockets per IP
	msgBurst         = 200 // messages one socket may send per msgWindow (a session's ICE trickle is ~10-50)
	msgWindow        = 10 * time.Second
	maxSecretGuesses = 5 // wrong secrets from one trusted device before A stops trusting it
	minSecret        = 8
	// shortcut: coturn rejects these after 24h, so a call running longer can't refresh its TURN relay; send fresh creds mid-session if that matters.
	turnTTL = 24 * time.Hour
)

// knownPerms are the powers A can grant a connecting device. A's own client enforces them.
var knownPerms = map[string]bool{
	"view": true, "voice": true, "control": true, "clipboard": true,
	"files_send": true, "files_receive": true, "terminal": true,
}

// msg is every message a client can send; each type uses a subset of fields.
type msg struct {
	Type      string          `json:"type"`
	Pubkey    string          `json:"pubkey"`
	Sig       string          `json:"sig"`
	To        string          `json:"to"`
	Code      string          `json:"code"`
	Secret    string          `json:"secret"`
	RequestID string          `json:"requestId"`
	Accept    bool            `json:"accept"`
	Trust     bool            `json:"trust"`
	Perms     []string        `json:"perms"`
	SessionID string          `json:"sessionId"`
	DeviceID  string          `json:"deviceId"`
	Data      json.RawMessage `json:"data"`
}

// out is any message the server sends.
type out map[string]any

type client struct {
	id   string
	ip   string
	conn *websocket.Conn
	q    chan out
	// Read loop only, so no lock.
	msgN     int
	msgReset time.Time
}

// ipCount is a fixed-window counter of wrong codes from one IP.
type ipCount struct {
	n     int
	reset time.Time
}

// send never blocks the hub: a client too slow to drain its queue is dropped.
func (c *client) send(m out) {
	select {
	case c.q <- m:
	default:
		c.conn.CloseNow()
	}
}

func (c *client) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-c.q:
			wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := wsjson.Write(wctx, c.conn, m)
			cancel()
			if err != nil {
				c.conn.CloseNow()
				return
			}
		}
	}
}

type oneTimeCode struct {
	code    string
	expires time.Time
	wrong   int // wrong guesses so far, from any device
}

type request struct{ from, to *client }

type session struct{ a, b *client }

// hub is all live, in-memory state. One mutex guards everything.
// ponytail: global lock, fine for one instance; shard or move to Redis if you scale out.
type hub struct {
	mu       sync.Mutex
	store    *store
	now      func() time.Time // swapped in tests to move time forward
	clients  map[string]*client
	codes    map[string]*oneTimeCode // target device ID -> its current code
	pending  map[string]*request
	sessions map[string]*session
	// shortcut: in memory, so a restart resets the count; fine at 5 tries per restart, persist if abused.
	secretWrong map[string]int // "owner peer" -> wrong secrets in a row
	iceURLs     []string       // STUN/TURN URLs handed to both sides at session start
	turnSecret  string         // coturn static-auth-secret; empty = no TURN credentials
	trustProxy  bool           // take the client IP from X-Forwarded-For (only behind a proxy you run)
	ipConns     map[string]int
	ipWrong     map[string]*ipCount
}

func newHub(st *store) *hub {
	return &hub{
		store:       st,
		now:         time.Now,
		clients:     map[string]*client{},
		codes:       map[string]*oneTimeCode{},
		pending:     map[string]*request{},
		sessions:    map[string]*session{},
		secretWrong: map[string]int{},
		ipConns:     map[string]int{},
		ipWrong:     map[string]*ipCount{},
	}
}

// clientIP is the address limits are counted against. Behind a proxy, the last
// X-Forwarded-For entry is the one our proxy appended, so the client can't forge it.
func (h *hub) clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); h.trustProxy && xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *hub) serveWS(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	h.mu.Lock()
	if h.ipConns[ip] >= maxConnsPerIP {
		h.mu.Unlock()
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	h.ipConns[ip]++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.ipConns[ip]--; h.ipConns[ip] <= 0 {
			delete(h.ipConns, ip)
		}
		h.mu.Unlock()
	}()

	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	id, err := handshake(ctx, conn)
	if err != nil {
		conn.Close(websocket.StatusPolicyViolation, "auth failed")
		return
	}

	c := &client{id: id, ip: ip, conn: conn, q: make(chan out, 32)}
	go c.writeLoop(ctx)
	h.register(c)
	defer h.unregister(c)

	for {
		var m msg
		if err := wsjson.Read(ctx, conn, &m); err != nil {
			return
		}
		if now := h.now(); now.After(c.msgReset) {
			c.msgN, c.msgReset = 0, now.Add(msgWindow)
		}
		if c.msgN++; c.msgN > msgBurst {
			conn.Close(websocket.StatusPolicyViolation, "too many messages")
			return
		}
		h.handle(c, m)
	}
}

func (h *hub) register(c *client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.clients[c.id]; old != nil {
		old.conn.CloseNow() // same device reconnected; the newest socket wins
	}
	h.clients[c.id] = c
	c.send(out{"type": "authed", "deviceId": c.id}) // under the lock, so it's always the first message
}

func (h *hub) unregister(c *client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[c.id] == c {
		delete(h.clients, c.id)
	}
	for id, s := range h.sessions {
		if s.a == c || s.b == c {
			h.endSession(id, s)
		}
	}
	for id, p := range h.pending {
		switch c {
		case p.to:
			p.from.send(out{"type": "rejected", "reason": "unavailable"})
		case p.from: // visitor left: take the Allow prompt off A's screen
			p.to.send(out{"type": "cancelled", "requestId": id})
		default:
			continue
		}
		delete(h.pending, id)
	}
}

func (h *hub) handle(c *client, m msg) {
	switch m.Type {
	case "new_code":
		h.mu.Lock()
		h.issueCode(c)
		h.mu.Unlock()
	case "set_secret":
		if len(m.Secret) < minSecret {
			c.send(out{"type": "error", "reason": "secret too short"})
			return
		}
		if err := h.store.setSecret(c.id, m.Secret); err != nil {
			log.Print(err)
			c.send(out{"type": "error", "reason": "internal"})
			return
		}
		c.send(out{"type": "secret_set"})
	case "connect":
		h.connect(c, m)
	case "consent":
		h.consent(c, m)
	case "signal":
		h.signal(c, m)
	case "end":
		h.end(c, m)
	case "untrust":
		h.untrust(c, m.DeviceID)
	case "list_trusted":
		list, err := h.store.listTrusted(c.id)
		if err != nil {
			log.Print(err)
			c.send(out{"type": "error", "reason": "internal"})
			return
		}
		c.send(out{"type": "trusted", "devices": list})
	default:
		c.send(out{"type": "error", "reason": "unknown type"})
	}
}

// issueCode gives c a fresh one-time code, replacing any older one. Caller holds h.mu.
func (h *hub) issueCode(c *client) {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000_000))
	otc := &oneTimeCode{code: fmt.Sprintf("%09d", n), expires: h.now().Add(codeTTL)}
	h.codes[c.id] = otc
	c.send(out{"type": "code", "code": otc.code, "expiresAt": otc.expires.Unix()})
}

func (h *hub) connect(c *client, m msg) {
	// Argon2 is slow on purpose, so check the secret before taking the lock.
	var perms []string
	secretOK, trusted := false, false
	if m.Secret != "" {
		perms, trusted = h.store.trustedPerms(m.To, c.id)
		secretOK = trusted && h.store.checkSecret(m.To, m.Secret)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	target := h.clients[m.To]
	if target == nil || target == c {
		c.send(out{"type": "rejected", "reason": "unavailable"})
		return
	}

	ok := secretOK
	if m.Secret == "" {
		if h.ipBlocked(c.ip) {
			c.send(out{"type": "rejected", "reason": "rate_limited"})
			return
		}
		otc := h.codes[m.To]
		ok = otc != nil && h.now().Before(otc.expires) && subtle.ConstantTimeCompare([]byte(otc.code), []byte(m.Code)) == 1
		if ok {
			delete(h.codes, m.To) // single use
		} else {
			h.countWrong(c.ip)
		}
		if !ok && otc != nil {
			// Count guesses per code, not per device: new keypairs are free,
			// so a per-device limit could be dodged. No one is locked out;
			// the code just changes and A reads the new one to the real visitor.
			if otc.wrong++; otc.wrong >= maxCodeGuesses {
				h.issueCode(target)
			}
		}
	}
	if !ok {
		if m.Secret != "" && trusted {
			h.wrongSecret(target, c)
		}
		c.send(out{"type": "rejected", "reason": "denied"}) // same reply for wrong code or secret
		return
	}
	delete(h.secretWrong, m.To+" "+c.id)

	if m.Secret != "" { // trusted device: no prompt, just tell the target who's in
		target.send(out{"type": "incoming", "from": c.id, "needsConsent": false})
		h.startSession(c, target, perms) // the powers A saved for this device last time
		return
	}
	id := randomID()
	h.pending[id] = &request{from: c, to: target}
	target.send(out{"type": "incoming", "requestId": id, "from": c.id, "needsConsent": true})
}

func (h *hub) consent(c *client, m msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.pending[m.RequestID]
	if p == nil || p.to != c {
		c.send(out{"type": "error", "reason": "unknown request"})
		return
	}
	for _, perm := range m.Perms {
		if !knownPerms[perm] {
			c.send(out{"type": "error", "reason": "unknown perm " + perm}) // request stays pending; A can retry
			return
		}
	}
	delete(h.pending, m.RequestID)
	if !m.Accept {
		p.from.send(out{"type": "rejected", "reason": "declined"})
		return
	}
	if m.Trust { // save the choice so A isn't asked again for this device
		if err := h.store.trust(c.id, p.from.id, m.Perms); err != nil {
			log.Print(err)
		}
	}
	h.startSession(p.from, c, m.Perms)
}

// startSession pairs two sockets. The initiator creates the WebRTC offer; perms are what
// the target (other) granted it, sent to both so A enforces them and B knows what it got.
// Caller holds h.mu.
func (h *hub) startSession(initiator, other *client, perms []string) {
	if perms == nil {
		perms = []string{} // JSON [] rather than null
	}
	id := randomID()
	h.sessions[id] = &session{initiator, other}
	initiator.send(out{"type": "session", "sessionId": id, "peer": other.id, "initiator": true, "perms": perms, "iceServers": h.iceServers(initiator.id)})
	other.send(out{"type": "session", "sessionId": id, "peer": initiator.id, "initiator": false, "perms": perms, "iceServers": h.iceServers(other.id)})
}

// iceServers is what a client passes to its RTCPeerConnection. TURN credentials follow
// coturn's use-auth-secret scheme, so coturn can check them with no per-user setup. Caller holds h.mu.
func (h *hub) iceServers(id string) []out {
	if len(h.iceURLs) == 0 {
		return []out{}
	}
	s := out{"urls": h.iceURLs}
	if h.turnSecret != "" {
		user := fmt.Sprintf("%d:%s", h.now().Add(turnTTL).Unix(), id)
		mac := hmac.New(sha1.New, []byte(h.turnSecret))
		mac.Write([]byte(user))
		s["username"], s["credential"] = user, base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return []out{s}
}

// wrongSecret counts a bad secret from a device target trusts. Only trusted devices get here,
// so a per-pair count can't be dodged with new keypairs. Caller holds h.mu.
func (h *hub) wrongSecret(target, c *client) {
	key := target.id + " " + c.id
	if h.secretWrong[key]++; h.secretWrong[key] < maxSecretGuesses {
		return
	}
	delete(h.secretWrong, key)
	if err := h.store.untrust(target.id, c.id); err != nil {
		log.Print(err)
		return
	}
	target.send(out{"type": "untrusted", "deviceId": c.id, "reason": "wrong secret"})
}

// untrust forgets peer, ends any session c has with it, and confirms.
func (h *hub) untrust(c *client, peer string) {
	if err := h.store.untrust(c.id, peer); err != nil {
		log.Print(err)
		c.send(out{"type": "error", "reason": "internal"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, s := range h.sessions {
		if (s.a == c && s.b.id == peer) || (s.b == c && s.a.id == peer) {
			h.endSession(id, s)
		}
	}
	c.send(out{"type": "untrusted", "deviceId": peer})
}

// signal relays SDP/ICE only between the two members of an active session.
func (h *hub) signal(c *client, m msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[m.SessionID]
	var peer *client
	switch {
	case s == nil:
	case s.a == c:
		peer = s.b
	case s.b == c:
		peer = s.a
	}
	if peer == nil {
		c.send(out{"type": "error", "reason": "no session"})
		return
	}
	peer.send(out{"type": "signal", "sessionId": m.SessionID, "from": c.id, "data": m.Data})
}

func (h *hub) end(c *client, m msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[m.SessionID]
	if s == nil || (s.a != c && s.b != c) {
		return
	}
	h.endSession(m.SessionID, s)
}

// endSession forgets a session and tells both sides. Caller holds h.mu.
func (h *hub) endSession(id string, s *session) {
	delete(h.sessions, id)
	s.a.send(out{"type": "ended", "sessionId": id})
	s.b.send(out{"type": "ended", "sessionId": id})
}

// ipBlocked says whether ip has used up its wrong codes for this window. Caller holds h.mu.
func (h *hub) ipBlocked(ip string) bool {
	w := h.ipWrong[ip]
	return w != nil && h.now().Before(w.reset) && w.n >= maxWrongPerIP
}

// countWrong records one wrong code from ip. Caller holds h.mu.
func (h *hub) countWrong(ip string) {
	now := h.now()
	if len(h.ipWrong) > 10_000 { // drop expired windows so the map can't grow forever
		for k, w := range h.ipWrong {
			if now.After(w.reset) {
				delete(h.ipWrong, k)
			}
		}
	}
	w := h.ipWrong[ip]
	if w == nil || now.After(w.reset) {
		w = &ipCount{reset: now.Add(ipWindow)}
		h.ipWrong[ip] = w
	}
	w.n++
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
