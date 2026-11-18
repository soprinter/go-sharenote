package snp07

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	if !ok || enc == "" || len(v) > nip98.MaxHeader {
		return nil, ErrAuthHeader
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || base64.StdEncoding.EncodeToString(b) != enc {
		return nil, ErrAuthHeader
	}
	ev, err := evt.Read(b)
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
	WhyURL             = "url"
	WhyMethod          = "method"
)

// AuthCheck is the NSP's view of the auth of calls to one endpoint.
type AuthCheck struct {
	EndpointURL string           // the endpoint's url, exactly as announced
	Started     time.Time        // the NSP's last start: an event created before it is auth-replayed
	Replay      *ReplayGuard     // accepted event ids, quota per key; nil checks no replay (tests only)
	Now         func() time.Time // nil: time.Now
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
// key, or auth-invalid (why: header for a nil event — no value, or one ReadAuthHeader does not read — clock-skew,
// payload-mismatch, bad-sig, url, method) or auth-replayed — each with server_time in unix ms.
func (a *AuthCheck) Verify(ev *nip01.Event, fullMethod string, received []byte) (string, *Refusal) {
	now := a.now()
	if received == nil {
		received = []byte{}
	}
	if ev == nil { // no authorization value, or one ReadAuthHeader does not read
		return "", a.refusal(CodeAuthInvalid, WhyHeader, now)
	}
	if !a.Started.IsZero() && int64(ev.CreatedAt) < a.Started.Unix() && ev.CreatedAt <= uint64(1)<<62 {
		return "", a.refusal(CodeAuthReplayed, "", now)
	}
	pk, err := nip98.VerifyEventAnyPubkey(ev, CallURL(a.EndpointURL, fullMethod), "POST", nip98.Options{
		Body: received, RequirePayload: true, Window: AuthWindow, Now: func() time.Time { return now },
	})
	if err == nil && a.Replay != nil {
		// Recorded only once every other check passed: a forged event never takes a place (ReplayGuard).
		err = a.Replay.Use(pk, ev.ID, now.Add(ReplayMemory), now)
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
	case errors.Is(err, nip98.ErrPayloadMismatch), errors.Is(err, nip98.ErrMissingPayloadTag):
		return "", a.refusal(CodeAuthInvalid, WhyPayloadMismatch, now)
	case errors.Is(err, nip98.ErrURLMismatch):
		return "", a.refusal(CodeAuthInvalid, WhyURL, now)
	case errors.Is(err, nip98.ErrMethodMismatch):
		return "", a.refusal(CodeAuthInvalid, WhyMethod, now)
	}
	return "", a.refusal(CodeAuthInvalid, WhyBadSig, now)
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

// Client calls an NSP endpoint's Templates service, signing every call over the exact bytes it sends.
type Client struct {
	Conn        grpc.ClientConnInterface
	Signer      nip98.EventSigner // the client key
	EndpointURL string            // the endpoint's url
	Features    []string          // sent in snp-features on every call but WorkStream (which signs them)
	Now         func() time.Time  // nil: time.Now

	mu     sync.Mutex
	offset time.Duration
}

// SetClockOffset sets the endpoint's clock offset (ClockOffset).
func (c *Client) SetClockOffset(d time.Duration) { c.mu.Lock(); c.offset = d; c.mu.Unlock() }

func (c *Client) now() time.Time {
	n := time.Now
	if c.Now != nil {
		n = c.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return n().Add(c.offset)
}

// prepare encodes req deterministically, signs the call over those bytes and returns the context and the bytes.
func (c *Client) prepare(ctx context.Context, method string, req proto.Message) (context.Context, encoded, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	ev, err := nip98.SignEvent(ctx, c.Signer, nip98.Request{URL: CallURL(c.EndpointURL, method), Method: "POST", Body: append([]byte{}, b...)}, c.now())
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

	digests sync.Map // request message pointer → its received bytes
}

type serverCodec struct{ v *Verifier }

func (serverCodec) Name() string { return codecName }
func (serverCodec) Marshal(v any) ([]byte, error) {
	return proto.Marshal(v.(proto.Message))
}
func (s serverCodec) Unmarshal(data []byte, v any) error {
	if sub, ok := v.(*snp07v1.BlockSubmission); ok {
		// Step 1 on the wire, before any message is built (P3F5-6): bytes that are not a canonical submission within
		// its list bounds — bytes no parser reads included — are left an empty message, refused block-malformed by the
		// interceptor, never a transport error (P3F4-1, P3F4S7-2).
		if !CanonicalSubmissionWire(data) || proto.Unmarshal(data, sub) != nil {
			proto.Reset(sub)
		}
	} else if err := proto.Unmarshal(data, v.(proto.Message)); err != nil {
		return err
	}
	s.v.digests.Store(v, append([]byte{}, data...))
	return nil
}

// CallAuth is the auth of one call: the key the event names, as read (before verification — an admission key only),
// the client's features, and Verify, which checks the event once and caches its answer.
type CallAuth struct {
	Claimed  string
	Features []string
	size     int    // the request's bytes as received
	received []byte // those bytes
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
	body, _ := raw.([]byte)
	md, _ := metadata.FromIncomingContext(ctx)
	a := &CallAuth{size: len(body), received: body}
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
				// Step 1: a server run with a larger limit still refuses the submission by its size, and bytes that
				// are not the canonical BlockSubmission are refused unsigned, before the proof of work (P3F4-1).
				r := CheckSubmissionSize(a.size)
				if _, ok := req.(*snp07v1.BlockSubmission); r == nil && (!ok || !CanonicalSubmissionWire(a.received)) {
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
