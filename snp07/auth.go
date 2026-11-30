package snp07

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// Metadata keys of an SNP-07 call.
const (
	MetadataAuth     = "authorization"
	MetadataFeatures = "snp-features"
)

// ReplayMemory is how long an NSP remembers an accepted auth event id, at least (SNP-07 §Auth).
const ReplayMemory = 150 * time.Second

// AuthWindow is how far an auth event's created_at may be from the NSP's clock, either way.
const AuthWindow = 60 * time.Second

// CallURL is the NIP-98 u of a call: the endpoint's url followed by the full method name
// ("/sharenote.snp07.v1.Templates/<Method>").
func CallURL(endpointURL, fullMethod string) string { return endpointURL + fullMethod }

// AuthEvent returns the NIP-98 kind:27235 event of one call, unsigned: u = CallURL, method POST, payload = SHA-256
// of the exact request bytes sent (the protobuf inside the gRPC frame). Sign it with the client key (ev.Sign or a
// keys.Signer).
func AuthEvent(endpointURL, fullMethod string, request []byte, createdAt time.Time) *nip01.Event {
	if request == nil {
		request = []byte{}
	}
	return nip98.NewEvent(nip98.Request{URL: CallURL(endpointURL, fullMethod), Method: "POST", Body: request}, createdAt)
}

// ErrAuthHeader is an authorization value no SNP reader takes: not "Nostr " and canonical padded standard base64 of
// at most nip98.MaxHeader bytes in all, or whose bytes are not an event text SNP-01 reads.
var ErrAuthHeader = errors.New("snp07: authorization header not read")

// ReadAuthHeader reads a call's authorization value the one way every SDK reads it (SNP-01 §Reading JSON, P3F4-5):
// "Nostr " then the canonical padded standard base64 (no line break, no other alphabet, the length at most
// nip98.MaxHeader), whose bytes are read as an event text (snp01.ReadEvent: strict UTF-8, each key once and spelled
// exactly, the value budget) — never by a lenient decoder that folds key case, keeps the last of two keys or reads an
// invalid byte as U+FFFD. Anything else is ErrAuthHeader: the call is auth-invalid with why header (P3F5-8), never
// bad-sig — the client's fault is the encoding, not its key or signature.
func ReadAuthHeader(v string) (*nip01.Event, error) {
	enc, ok := strings.CutPrefix(v, nip98.AuthScheme)
	if !ok {
		return nil, ErrAuthHeader
	}
	ev, err := evt.ReadBase64(enc, nip98.MaxHeader-len(nip98.AuthScheme))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthHeader, err)
	}
	return &ev, nil
}

// Why values of auth-invalid.
const (
	WhyClockSkew       = "clock-skew"
	WhyPayloadMismatch = "payload-mismatch"
	WhyBadSig          = "bad-sig"
	WhyHeader          = "header" // the authorization value missing, or not "Nostr " + canonical padded base64 of an event text SNP-01 reads
	WhyShape           = "shape"  // a readable event that is no NIP-98 event of a call: another kind, not exactly one u and one method tag, or more than one payload tag, any of them not of two elements (P3F6-6, P3R7-COR-05)
	WhyURL             = "url"
	WhyMethod          = "method"
)

// AuthCheck is the NSP's view of the auth of calls to one endpoint.
type AuthCheck struct {
	EndpointURL string           // the endpoint's url, exactly as announced
	Started     time.Time        // the NSP's last start: an event created before it — any created_at not wholly after it, the start's own second included when the start has a fraction — is auth-replayed (HASHUB-2004)
	Replay      *ReplayGuard     // accepted event ids, quota per key; nil checks no replay (tests only)
	Now         func() time.Time // nil: time.Now
	// Accepted, when set, is called with the key and created_at of each event accepted, after its id is recorded and
	// before the call is answered: the NSP keeps, across a restart, each key's highest created_at that lies after its
	// stop (only keys that signed ahead of its clock), and serves it back through HighestBefore (SNP-07 §Auth,
	// SPEC1-16). An error
	// refuses the call rate-limited, retry_after 1: an accept the NSP could not keep is never answered.
	Accepted func(key string, createdAt int64) error
	// HighestBefore, when set, gives the highest created_at the NSP accepted from key before its last start (0: none):
	// that key's start bound is StartAfter(Started, it), so a key that sent an event dated ahead locks out only
	// itself, never another client.
	HighestBefore func(key string) int64
}

// StartAfter is a key's start bound: the later of the NSP's start and one second past the highest created_at it
// accepted from that key before the start (SNP-07 §Auth). An event dated ahead of the NSP's clock — inside
// AuthWindow — and accepted before a restart is then auth-replayed after it, though its created_at is past the new
// start and the replay memory is gone. highest <= 0 is none kept.
func StartAfter(start time.Time, highest int64) time.Time {
	if highest <= 0 || highest >= int64(1)<<62 {
		return start
	}
	if h := time.Unix(highest+1, 0); h.After(start) {
		return h
	}
	return start
}

func (a *AuthCheck) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *AuthCheck) refusal(code, why string, now time.Time) *Refusal {
	r := NewRefusal(code, "NIP-98 auth", "server_time", strconv.FormatInt(now.UnixMilli(), 10))
	if why != "" {
		r.Metadata["why"] = why
	}
	return r
}

// Verify checks one call's auth event over the exact request bytes received (SNP-07 §Auth) and returns the client
// key, or auth-invalid (why: header for a nil event — no value, or one ReadAuthHeader does not read — shape for a
// readable event of another kind, without exactly one u and one method tag, or with more than one payload tag, each
// of exactly two elements (P3F6-6, P3R7-COR-05), then bad-sig for an id or signature that fails, clock-skew, url and
// method in their tags' order, and last payload-mismatch — no payload tag, or one not byte for byte the lowercase hex
// SHA-256 of the received bytes (P3R8-COR-06)) or auth-replayed — each with server_time in unix ms.
func (a *AuthCheck) Verify(ev *nip01.Event, fullMethod string, received []byte) (string, *Refusal) {
	now := a.now()
	if received == nil {
		received = []byte{}
	}
	if ev == nil { // no authorization value, or one ReadAuthHeader does not read
		return "", a.refusal(CodeAuthInvalid, WhyHeader, now)
	}
	if !authShape(ev) {
		return "", a.refusal(CodeAuthInvalid, WhyShape, now)
	}
	// SNP-01's forms (P3F11-2): an event handed in as a struct, not read by ReadAuthHeader, has its id, pubkey and
	// sig checked as lowercase hex here, since nmilat's verifier decodes hex in either case.
	if !evt.IsHex64(ev.ID) || !evt.IsHex64(ev.PubKey) || !evt.IsHex128(ev.Sig) {
		return "", a.refusal(CodeAuthInvalid, WhyBadSig, now)
	}
	if !a.Started.IsZero() && ev.CreatedAt <= uint64(1)<<62 {
		bound := a.Started
		if a.HighestBefore != nil {
			bound = StartAfter(bound, a.HighestBefore(ev.PubKey))
		}
		if int64(ev.CreatedAt) < startSecond(bound) {
			return "", a.refusal(CodeAuthReplayed, "", now)
		}
	}
	// nmilat checks the kind, signature, window, url and method; the payload is payloadExact's alone, after them
	// (P3R8-LAT-01): the body is hashed once, and payload-mismatch stays the last why.
	pk, err := nip98.VerifyEventAnyPubkey(ev, CallURL(a.EndpointURL, fullMethod), "POST", nip98.Options{
		Window: AuthWindow, Now: func() time.Time { return now },
	})
	if err == nil && !payloadExact(ev, received) {
		err = nip98.ErrPayloadMismatch
	}
	if err == nil && a.Replay != nil {
		// Recorded only once every other check passed: a forged event never takes a place (ReplayGuard).
		err = a.Replay.Use(pk, ev.ID, now.Add(ReplayMemory), now)
	}
	if err == nil && a.Accepted != nil && a.Accepted(pk, int64(ev.CreatedAt)) != nil {
		return "", NewRefusal(CodeRateLimited, "auth accept not kept", "retry_after", "1")
	}
	switch {
	case err == nil:
		return pk, nil
	case errors.Is(err, nip98.ErrReplayed):
		return "", a.refusal(CodeAuthReplayed, "", now)
	case errors.Is(err, nip98.ErrReplayCacheFull):
		return "", NewRefusal(CodeRateLimited, "auth replay cache full", "retry_after", "1")
	case errors.Is(err, ErrKeyQuota):
		return "", NewRefusal(CodeRateLimited, "this key's auth quota is used up", "retry_after", "1")
	case errors.Is(err, ErrMemoryNearlyFull):
		return "", NewRefusal(CodeRateLimited, "auth replay memory nearly full: only keys this NSP serves get in until ids expire", "retry_after", "1")
	case errors.Is(err, nip98.ErrEventExpired):
		return "", a.refusal(CodeAuthInvalid, WhyClockSkew, now)
	case errors.Is(err, nip98.ErrPayloadMismatch):
		return "", a.refusal(CodeAuthInvalid, WhyPayloadMismatch, now)
	case errors.Is(err, nip98.ErrURLMismatch):
		return "", a.refusal(CodeAuthInvalid, WhyURL, now)
	case errors.Is(err, nip98.ErrMethodMismatch):
		return "", a.refusal(CodeAuthInvalid, WhyMethod, now)
	}
	return "", a.refusal(CodeAuthInvalid, WhyBadSig, now)
}

// startSecond is Started rounded up to a whole second: the earliest created_at the NSP accepts (HASHUB-2004).
// created_at counts whole seconds, so an event of the second the NSP started in, when the start is past that second's
// first instant, may have been signed — and accepted — before the start, whose replay memory is gone: it is
// auth-replayed, and the client re-signs at a later created_at (SNP-07 §Auth, §Identical calls).
func startSecond(t time.Time) int64 {
	s := t.Unix()
	if t.Nanosecond() != 0 {
		s++
	}
	return s
}

// authShape reports whether a readable event has the shape of a call's NIP-98 event (SNP-07 §Auth, P3F6-6, the
// one NIP-98 tag rule SNP-09's caller proof states too, P3R7-COR-05): kind 27235, exactly one u and exactly one
// method tag and at most one payload tag, each of exactly two elements. A repeated tag is refused, never read
// first-wins, so every reader checks the one u, method and payload the signer wrote.
func authShape(ev *nip01.Event) bool {
	if ev.Kind != nip98.KindHTTPAuth {
		return false
	}
	u, m, p := 0, 0, 0
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "u":
			u++
		case "method":
			m++
		case "payload":
			p++
		default:
			continue
		}
		if len(t) != 2 {
			return false
		}
	}
	return u == 1 && m == 1 && p <= 1
}

// payloadExact reports whether ev has a payload tag that is the lowercase hex SHA-256 of received, byte for byte
// (SNP-07 §Auth, P3R7-ATT-04): the only payload check of a call — always required, a 0-byte body included — and never
// case-insensitive, a second spelling of one hash no SNP reader accepts. It allocates nothing.
func payloadExact(ev *nip01.Event, received []byte) bool {
	for _, t := range ev.Tags {
		if len(t) == 2 && t[0] == "payload" {
			sum := sha256.Sum256(received)
			var want [2 * sha256.Size]byte
			hex.Encode(want[:], sum[:])
			return t[1] == string(want[:])
		}
	}
	return false
}

// ClockOffset is a client's per-endpoint clock offset after a clock-skew or auth-replayed refusal: server_time −
// local time + half the round trip. It signs every later call to that endpoint with created_at = local + offset.
func ClockOffset(serverTimeMs int64, local time.Time, rtt time.Duration) time.Duration {
	return time.Duration(serverTimeMs)*time.Millisecond - time.Duration(local.UnixNano()) + rtt/2
}

// ---------------------------------------------------------------------------------------------------- gRPC wiring

// codecName replaces grpc's default proto codec on both sides: the client sends exactly the bytes it signed, and
// the server hashes exactly the bytes it received, never a re-encoding.
const codecName = "proto"

// encoded is a request already encoded, sent as is.
type encoded []byte

type clientCodec struct{}

func (clientCodec) Name() string { return codecName }
func (clientCodec) Marshal(v any) ([]byte, error) {
	if b, ok := v.(encoded); ok {
		return b, nil
	}
	return proto.Marshal(v.(proto.Message))
}
func (clientCodec) Unmarshal(data []byte, v any) error {
	return proto.Unmarshal(data, v.(proto.Message))
}

// Client calls an NSP endpoint's Templates service, signing every call over the exact bytes it sends. A call identical
// to an earlier one (the same method and request bytes: the same auth event but for its created_at) is signed at a
// created_at past the earlier one's, so the NSP never answers it auth-replayed (SNP-07 §Auth, N2SF-13).
type Client struct {
	Conn        grpc.ClientConnInterface
	Signer      nip98.EventSigner // the client key
	EndpointURL string            // the endpoint's url
	Features    []string          // sent in snp-features on every call but WorkStream (which signs them)
	Now         func() time.Time  // nil: time.Now

	mu     sync.Mutex
	offset time.Duration
	signed map[[32]byte]int64 // the created_at each call was last signed at, by the hash of its method and bytes
	swept  int64              // the second signed was last swept at
}

// SetClockOffset sets the endpoint's clock offset (ClockOffset). The created_at signed so far were on the old clock
// and are forgotten: a client ahead of the NSP, refused clock-skew, would otherwise sign its retry of the same call
// one second past the refused one — ahead again, for as long as it retries (GO-SHARENOTE-0017, N2SF-PY-1). The sweep
// mark is on the old clock too and is reset: after an offset that moves the clock back it would stop every sweep
// until the clock caught up, and the memory would grow with every call (N2SF-20).
func (c *Client) SetClockOffset(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset = d
	clear(c.signed)
	c.swept = 0
}

func (c *Client) now() time.Time {
	n := time.Now
	if c.Now != nil {
		n = c.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return n().Add(c.offset)
}

// signedMemory is how long a client remembers the created_at it signed a call at: past it the clock has moved on.
const signedMemory = 5

// stamp is the created_at to sign a call to method with request bytes b at: now, or one second past the created_at
// the same call was last signed at when that is not earlier (SNP-07 §Auth, N2SF-13: an event id covers created_at
// in whole seconds, so two identical calls in one second would be one event, the second refused auth-replayed).
func (c *Client) stamp(method string, b []byte) time.Time {
	at := c.now()
	k := sha256.Sum256(append([]byte(method+"\x00"), b...))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.signed == nil {
		c.signed = map[[32]byte]int64{}
	}
	sec := at.Unix()
	if last, ok := c.signed[k]; ok && last >= sec {
		at = time.Unix(last+1, 0)
		sec = last + 1
	}
	if now := at.Unix(); now > c.swept { // at most one sweep a second: a call costs O(1) amortized
		c.swept = now
		for q, s := range c.signed {
			if s < now-signedMemory {
				delete(c.signed, q)
			}
		}
	}
	c.signed[k] = sec
	return at
}

// prepare encodes req deterministically, signs the call over those bytes and returns the context and the bytes.
func (c *Client) prepare(ctx context.Context, method string, req proto.Message) (context.Context, encoded, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	ev, err := nip98.SignEvent(ctx, c.Signer, nip98.Request{URL: CallURL(c.EndpointURL, method), Method: "POST", Body: append([]byte{}, b...)}, c.stamp(method, b))
	if err != nil {
		return nil, nil, err
	}
	h, err := nip98.AuthHeader(ev)
	if err != nil {
		return nil, nil, err
	}
	kv := []string{MetadataAuth, h}
	if method != snp07v1.Templates_WorkStream_FullMethodName && len(c.Features) > 0 {
		kv = append(kv, MetadataFeatures, strings.Join(c.Features, ","))
	}
	return metadata.AppendToOutgoingContext(ctx, kv...), encoded(b), nil
}

// ClientCallOptions are the call options every Client call carries first: a receive limit of MaxTemplateMessage, so
// no answer past it is decoded (SNP-07 §Templates, client check 1). A caller's own options come after and win.
func ClientCallOptions() []grpc.CallOption {
	return []grpc.CallOption{grpc.MaxCallRecvMsgSize(MaxTemplateMessage)}
}

func unary[Res any](ctx context.Context, c *Client, method string, req proto.Message, opts []grpc.CallOption) (*Res, error) {
	ctx, b, err := c.prepare(ctx, method, req)
	if err != nil {
		return nil, err
	}
	out := new(Res)
	if err := c.Conn.Invoke(ctx, method, b, out, append(ClientCallOptions(), append(opts, grpc.ForceCodec(clientCodec{}))...)...); err != nil {
		return nil, err
	}
	return out, nil
}

func stream[Res any](ctx context.Context, c *Client, desc *grpc.StreamDesc, method string, req proto.Message, opts []grpc.CallOption) (grpc.ServerStreamingClient[Res], error) {
	ctx, b, err := c.prepare(ctx, method, req)
	if err != nil {
		return nil, err
	}
	s, err := c.Conn.NewStream(ctx, desc, method, append(ClientCallOptions(), append(opts, grpc.ForceCodec(clientCodec{}))...)...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[encoded, Res]{ClientStream: s}
	if err := x.SendMsg(b); err != nil {
		return nil, err
	}
	if err := x.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

func streamDesc(name string) *grpc.StreamDesc {
	for i := range snp07v1.Templates_ServiceDesc.Streams {
		if snp07v1.Templates_ServiceDesc.Streams[i].StreamName == name {
			return &snp07v1.Templates_ServiceDesc.Streams[i]
		}
	}
	panic("snp07: no stream " + name)
}

// WorkStream opens the template stream for req.
func (c *Client) WorkStream(ctx context.Context, req *snp07v1.WorkRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.Template], error) {
	return stream[snp07v1.Template](ctx, c, streamDesc("WorkStream"), snp07v1.Templates_WorkStream_FullMethodName, req, opts)
}

// SubmitBlock sends a block.
func (c *Client) SubmitBlock(ctx context.Context, req *snp07v1.BlockSubmission, opts ...grpc.CallOption) (*snp07v1.BlockResult, error) {
	return unary[snp07v1.BlockResult](ctx, c, snp07v1.Templates_SubmitBlock_FullMethodName, req, opts)
}

// BlockStatus reads, and with follow follows, the states of the caller's blocks.
func (c *Client) BlockStatus(ctx context.Context, req *snp07v1.BlockStatusRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.BlockState], error) {
	return stream[snp07v1.BlockState](ctx, c, streamDesc("BlockStatus"), snp07v1.Templates_BlockStatus_FullMethodName, req, opts)
}

// ChainEvents opens the tip stream.
func (c *Client) ChainEvents(ctx context.Context, req *snp07v1.ChainEventsRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.ChainEvent], error) {
	return stream[snp07v1.ChainEvent](ctx, c, streamDesc("ChainEvents"), snp07v1.Templates_ChainEvents_FullMethodName, req, opts)
}

// ChainInfo reads the public chain view and the NSP's versions.
func (c *Client) ChainInfo(ctx context.Context, req *snp07v1.ChainInfoRequest, opts ...grpc.CallOption) (*snp07v1.ChainInfoResponse, error) {
	return unary[snp07v1.ChainInfoResponse](ctx, c, snp07v1.Templates_ChainInfo_FullMethodName, req, opts)
}

// Account reads, and with follow follows, the key's access per group.
func (c *Client) Account(ctx context.Context, req *snp07v1.AccountRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.AccountInfo], error) {
	return stream[snp07v1.AccountInfo](ctx, c, streamDesc("Account"), snp07v1.Templates_Account_FullMethodName, req, opts)
}

// Verifier authenticates every call on the NSP's side (ServerOptions). Every handler finds the call's CallAuth in
// its context; a call of a method in Deferred reaches its handler before its auth is verified (SubmitBlock: the
// block is submitted first), and the handler calls CallAuth.Verify itself, in parallel with its work.
type Verifier struct {
	Check    AuthCheck
	Deferred map[string]bool // full method names whose auth the handler verifies
	// Admit, when set, is §Blocks step 2 on a SubmitBlock request's wire fields (P3F6-5): called by the codec once
	// step 1 passed (ReadSubmissionHead) and before proto.Unmarshal — the NSP's template lookup, or its token check,
	// then Template.Admits. A refusal (template-unknown, block-malformed) is answered unsigned before auth, and the
	// submission is never parsed: keyless junk costs a scan and a lookup, never a parse. nil admits every step-1
	// submission to the parse (the handler then runs step 2 on the message).
	Admit func(SubmissionHead) *Refusal

	digests sync.Map // request message pointer → its received
}

// received is a request as the codec saw it: its bytes and, for a SubmitBlock, the refusal of steps 1–2 (nil: the
// submission passed them and was parsed) — the interceptor answers it without scanning the bytes again (P3R6-LAT-02).
type received struct {
	raw     []byte
	refusal *Refusal
}

type serverCodec struct{ v *Verifier }

func (serverCodec) Name() string { return codecName }
func (serverCodec) Marshal(v any) ([]byte, error) {
	return proto.Marshal(v.(proto.Message))
}
func (s serverCodec) Unmarshal(data []byte, v any) error {
	rec := received{raw: append([]byte{}, data...)}
	if sub, ok := v.(*snp07v1.BlockSubmission); ok {
		// Steps 1 and 2 on the wire, before any message is built (P3F5-6, P3F6-5): bytes that are not a canonical
		// submission within its list bounds — bytes no parser reads included — and a head Admit refuses are left an
		// empty message, refused by the interceptor, never a transport error (P3F4-1, P3F4S7-2).
		rec.refusal = s.v.admitSubmission(data, sub)
	} else if err := proto.Unmarshal(data, v.(proto.Message)); err != nil {
		return err
	}
	s.v.digests.Store(v, rec)
	return nil
}

// admitSubmission runs §Blocks steps 1 and 2 on a SubmitBlock request's bytes and parses only what they admit into
// sub, which is left empty on a refusal.
func (v *Verifier) admitSubmission(data []byte, sub *snp07v1.BlockSubmission) *Refusal {
	r := CheckSubmissionSize(len(data))
	if r == nil {
		head, ok := ReadSubmissionHead(data)
		switch {
		case !ok:
			r = errNotCanonical()
		case v.Admit != nil:
			r = v.Admit(head)
		}
	}
	if r == nil && proto.Unmarshal(data, sub) != nil {
		r = errNotCanonical()
	}
	if r != nil {
		proto.Reset(sub)
	}
	return r
}

// CallAuth is the auth of one call: the key the event names, as read (before verification — an admission key only),
// the client's features, and Verify, which checks the event once and caches its answer.
type CallAuth struct {
	Claimed  string
	Features []string
	size     int      // the request's bytes as received
	received []byte   // those bytes
	seen     bool     // the codec saw the request
	step     *Refusal // a SubmitBlock's step-1/2 refusal, from the codec
	once     sync.Once
	verify   func() (string, *Refusal)
	key      string
	refusal  *Refusal
}

// Received returns the request's bytes as received (the protobuf inside the gRPC frame): what a SubmitBlock's
// submission_digest hashes (SubmissionDigestOf). The caller must not modify them.
func (a *CallAuth) Received() []byte { return a.received }

// Verify verifies the call's auth (once) and returns the client key or the refusal.
func (a *CallAuth) Verify() (string, *Refusal) {
	a.once.Do(func() { a.key, a.refusal = a.verify() })
	return a.key, a.refusal
}

type callAuthKey struct{}

// CallAuthOf returns the call's CallAuth.
func CallAuthOf(ctx context.Context) (*CallAuth, bool) {
	a, ok := ctx.Value(callAuthKey{}).(*CallAuth)
	return a, ok
}

func (v *Verifier) callAuth(ctx context.Context, method string, msg any) *CallAuth {
	raw, _ := v.digests.LoadAndDelete(msg)
	rec, seen := raw.(received)
	body := rec.raw
	md, _ := metadata.FromIncomingContext(ctx)
	a := &CallAuth{size: len(body), received: body, seen: seen, step: rec.refusal}
	if f := md.Get(MetadataFeatures); len(f) == 1 {
		a.Features = ParseFeatures(f[0])
	}
	if w, ok := msg.(*snp07v1.WorkRequest); ok {
		a.Features = ParseFeatureList(w.GetFeatures())
	}
	var ev *nip01.Event
	if vals := md.Get(MetadataAuth); len(vals) == 1 {
		ev, _ = ReadAuthHeader(vals[0])
	}
	if ev != nil {
		a.Claimed = ev.PubKey
	}
	a.verify = func() (string, *Refusal) {
		if body == nil {
			return "", NewRefusal(CodeAuthInvalid, "request bytes not seen by the codec", "why", WhyPayloadMismatch)
		}
		return v.Check.Verify(ev, method, body)
	}
	return a
}

// ServerOptions returns the codec, the receive limit and the interceptors that authenticate every call; pass them
// to grpc.NewServer. Every Templates request is small, so the transport's receive limit is MaxSubmission: a larger
// request is refused by gRPC (RESOURCE_EXHAUSTED) before any byte of it is parsed or copied (SNP-07 §Blocks step 1).
func (v *Verifier) ServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxSubmission),
		grpc.ForceServerCodec(serverCodec{v}),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			a := v.callAuth(ctx, info.FullMethod, req)
			if info.FullMethod == snp07v1.Templates_SubmitBlock_FullMethodName {
				// Steps 1 and 2 as the codec found them, scanned once (P3R6-LAT-02): the size, the canonical bytes
				// (P3F4-1) and Admit — each refused unsigned, before auth and the proof of work.
				r := a.step
				if _, ok := req.(*snp07v1.BlockSubmission); r == nil && (!ok || !a.seen) {
					r = errNotCanonical()
				}
				if r != nil {
					return nil, r.GRPCStatus().Err()
				}
			}
			if !v.Deferred[info.FullMethod] {
				if _, r := a.Verify(); r != nil {
					return nil, r.GRPCStatus().Err()
				}
			}
			return h(context.WithValue(ctx, callAuthKey{}, a), req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			return h(srv, &authStream{ServerStream: ss, v: v, method: info.FullMethod, ctx: ss.Context()})
		}),
	}
}

type authStream struct {
	grpc.ServerStream
	v      *Verifier
	method string
	ctx    context.Context
	done   bool
}

func (s *authStream) Context() context.Context { return s.ctx }

// RecvMsg verifies the stream's one request, once, when it opens.
func (s *authStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	if s.done {
		return nil
	}
	s.done = true
	a := s.v.callAuth(s.ServerStream.Context(), s.method, m)
	if _, r := a.Verify(); r != nil {
		return r.GRPCStatus().Err()
	}
	s.ctx = context.WithValue(s.ServerStream.Context(), callAuthKey{}, a)
	return nil
}

// PayloadHash is the payload tag of a call over request bytes: SHA-256, lowercase hex.
func PayloadHash(request []byte) string {
	s := sha256.Sum256(request)
	return fmt.Sprintf("%x", s[:])
}
