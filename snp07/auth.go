package snp07

import (
	"context"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// MetadataKey is the gRPC metadata key of the NIP-98 auth (SNP-07 §Transport).
const MetadataKey = "authorization"

// CallURL is the NIP-98 `u` of a call: the announcement's url followed by the full method name
// (`/snp07.v1.Templates/<Method>`).
func CallURL(baseURL, fullMethod string) string { return baseURL + fullMethod }

// payloadOf returns the bytes a call's payload tag covers: the deterministic serialization of a WorkRequest or a
// BlockSubmission, and nil (no payload tag) for any other message.
func payloadOf(msg any) ([]byte, error) {
	switch m := msg.(type) {
	case *snp07v1.WorkRequest, *snp07v1.BlockSubmission:
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.(proto.Message))
		if b == nil && err == nil {
			b = []byte{}
		}
		return b, err
	}
	return nil, nil
}

// request is the NIP-98 request a call of fullMethod carrying msg makes: u = CallURL, method POST, and a payload tag
// over msg when it is a WorkRequest or a BlockSubmission.
func request(baseURL, fullMethod string, msg any) (nip98.Request, error) {
	body, err := payloadOf(msg)
	if err != nil {
		return nip98.Request{}, err
	}
	return nip98.Request{URL: CallURL(baseURL, fullMethod), Method: "POST", Body: body}, nil
}

// AuthEvent returns the signed NIP-98 event (nmilat's deterministic nip98.NewEvent) for a call of fullMethod carrying
// msg: u = CallURL, method POST, and a payload tag over msg when it is a WorkRequest or a BlockSubmission.
func AuthEvent(secretKey, baseURL, fullMethod string, msg any, now time.Time) (nip01.Event, error) {
	req, err := request(baseURL, fullMethod, msg)
	if err != nil {
		return nip01.Event{}, err
	}
	ev := nip98.NewEvent(req, now)
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, err
	}
	return *ev, nil
}

// AuthEventWith is AuthEvent signed by signer — a key in a keyring or a NIP-46 bunker (nip98.SignEvent): a signer's
// error is returned wrapped, and an event it changed or signed invalidly is refused (nip98.ErrSigner).
func AuthEventWith(ctx context.Context, signer keys.Signer, baseURL, fullMethod string, msg any, now time.Time) (nip01.Event, error) {
	req, err := request(baseURL, fullMethod, msg)
	if err != nil {
		return nip01.Event{}, err
	}
	ev, err := nip98.SignEvent(ctx, signer, req, now)
	if err != nil {
		return nip01.Event{}, err
	}
	return *ev, nil
}

// WithAuthSigner is WithAuth signed by signer.
func WithAuthSigner(ctx context.Context, signer keys.Signer, baseURL, fullMethod string, msg any, now time.Time) (context.Context, error) {
	ev, err := AuthEventWith(ctx, signer, baseURL, fullMethod, msg, now)
	if err != nil {
		return nil, err
	}
	return withHeader(ctx, &ev)
}

// WithAuth returns ctx carrying the `authorization: Nostr <base64 event>` metadata for one call.
func WithAuth(ctx context.Context, secretKey, baseURL, fullMethod string, msg any, now time.Time) (context.Context, error) {
	ev, err := AuthEvent(secretKey, baseURL, fullMethod, msg, now)
	if err != nil {
		return nil, err
	}
	return withHeader(ctx, &ev)
}

func withHeader(ctx context.Context, ev *nip01.Event) (context.Context, error) {
	h, err := nip98.AuthHeader(ev)
	if err != nil {
		return nil, err
	}
	return metadata.AppendToOutgoingContext(ctx, MetadataKey, h), nil
}

// Client calls an NSP's Templates service, signing every call with the client's key. The NIP-98 event of a
// streaming call covers its request, so it is built per call here rather than by a stream interceptor (which runs
// before the request is known).
type Client struct {
	Templates snp07v1.TemplatesClient
	SecretKey string
	// Signer, when set, signs the calls instead of SecretKey: a key in a keyring or a NIP-46 bunker.
	Signer keys.Signer
	// BaseURL is the url of the NSP's kind:31725 announcement.
	BaseURL string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// NewClient returns a Client over conn.
func NewClient(conn grpc.ClientConnInterface, secretKey, baseURL string) *Client {
	return &Client{Templates: snp07v1.NewTemplatesClient(conn), SecretKey: secretKey, BaseURL: baseURL}
}

// NewClientWithSigner returns a Client over conn that signs every call with signer.
func NewClientWithSigner(conn grpc.ClientConnInterface, signer keys.Signer, baseURL string) *Client {
	return &Client{Templates: snp07v1.NewTemplatesClient(conn), Signer: signer, BaseURL: baseURL}
}

// auth returns ctx carrying the call's auth, signed by Signer when set, else by SecretKey.
func (c *Client) auth(ctx context.Context, fullMethod string, msg any) (context.Context, error) {
	if c.Signer != nil {
		return WithAuthSigner(ctx, c.Signer, c.BaseURL, fullMethod, msg, c.now())
	}
	return WithAuth(ctx, c.SecretKey, c.BaseURL, fullMethod, msg, c.now())
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// WorkStream opens the template stream for req.
func (c *Client) WorkStream(ctx context.Context, req *snp07v1.WorkRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.Template], error) {
	ctx, err := c.auth(ctx, snp07v1.Templates_WorkStream_FullMethodName, req)
	if err != nil {
		return nil, err
	}
	return c.Templates.WorkStream(ctx, req, opts...)
}

// SubmitBlock sends a merged note whose header is a block.
func (c *Client) SubmitBlock(ctx context.Context, req *snp07v1.BlockSubmission, opts ...grpc.CallOption) (*snp07v1.BlockResult, error) {
	ctx, err := c.auth(ctx, snp07v1.Templates_SubmitBlock_FullMethodName, req)
	if err != nil {
		return nil, err
	}
	return c.Templates.SubmitBlock(ctx, req, opts...)
}

// ChainEvents opens the tip stream of a chain.
func (c *Client) ChainEvents(ctx context.Context, req *snp07v1.ChainEventsRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[snp07v1.ChainEvent], error) {
	ctx, err := c.auth(ctx, snp07v1.Templates_ChainEvents_FullMethodName, req)
	if err != nil {
		return nil, err
	}
	return c.Templates.ChainEvents(ctx, req, opts...)
}

// Verifier checks the NIP-98 auth of every call on the NSP side and puts the client's key in the call's context
// (ClientKey).
type Verifier struct {
	// BaseURL is the url of the NSP's announcement.
	BaseURL string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Authorize, when set, may refuse or rate-limit a verified key with a status error (PERMISSION_DENIED,
	// RESOURCE_EXHAUSTED).
	Authorize func(ctx context.Context, pubkey string) error
}

type clientKey struct{}

// ClientKey returns the verified client pubkey of a call.
func ClientKey(ctx context.Context) (string, bool) {
	k, ok := ctx.Value(clientKey{}).(string)
	return k, ok
}

// verify checks the call's auth over msg and returns ctx with the client key.
func (v *Verifier) verify(ctx context.Context, fullMethod string, msg any) (context.Context, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get(MetadataKey)
	if len(vals) != 1 {
		return nil, status.Error(codes.Unauthenticated, "missing NIP-98 authorization")
	}
	ev, err := nip98.ParseAuthHeader(vals[0])
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	req, err := request(v.BaseURL, fullMethod, msg)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	// A call whose message has a payload must carry the payload tag over it.
	pk, err := nip98.VerifyEventAnyPubkey(ev, req.URL, req.Method, nip98.Options{Body: req.Body, RequirePayload: req.Body != nil, Now: now})
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if v.Authorize != nil {
		if err := v.Authorize(ctx, pk); err != nil {
			return nil, err
		}
	}
	return context.WithValue(ctx, clientKey{}, pk), nil
}

// UnaryInterceptor verifies unary calls (SubmitBlock).
func (v *Verifier) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := v.verify(ctx, info.FullMethod, req)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamInterceptor verifies server-streaming calls (WorkStream, ChainEvents) when the handler receives the
// request, before the service sees it.
func (v *Verifier) StreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, &authStream{ServerStream: ss, v: v, method: info.FullMethod, ctx: ss.Context()})
	}
}

type authStream struct {
	grpc.ServerStream
	v        *Verifier
	method   string
	ctx      context.Context
	verified bool
}

func (s *authStream) Context() context.Context { return s.ctx }

func (s *authStream) RecvMsg(m any) error {
	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	if s.verified {
		return nil
	}
	ctx, err := s.v.verify(s.ServerStream.Context(), s.method, m)
	if err != nil {
		return err
	}
	s.ctx, s.verified = ctx, true
	return nil
}
