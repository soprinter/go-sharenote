package snp07

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const nspURL = "https://nsp.example"

// fakeNSP serves the vector template, the vector note as a known block, and two chain events.
type fakeNSP struct {
	snp07v1.UnimplementedTemplatesServer
	tpl  *snp07v1.Template
	seen []string // client keys per call
}

func (f *fakeNSP) record(ctx context.Context) {
	k, _ := ClientKey(ctx)
	f.seen = append(f.seen, k)
}

func (f *fakeNSP) WorkStream(_ *snp07v1.WorkRequest, s grpc.ServerStreamingServer[snp07v1.Template]) error {
	f.record(s.Context())
	return s.Send(f.tpl)
}

func (f *fakeNSP) SubmitBlock(ctx context.Context, req *snp07v1.BlockSubmission) (*snp07v1.BlockResult, error) {
	f.record(ctx)
	if req.GetTemplateId() != f.tpl.GetId() {
		return nil, TemplateNotFound(req.GetTemplateId())
	}
	n, err := CheckSubmission(req.GetNote(), f.tpl.GetBits())
	if err != nil {
		return nil, err
	}
	return &snp07v1.BlockResult{Block: hex.EncodeToString(n.H[:]), Accepted: true}, nil
}

func (f *fakeNSP) ChainEvents(_ *snp07v1.ChainEventsRequest, s grpc.ServerStreamingServer[snp07v1.ChainEvent]) error {
	f.record(s.Context())
	return s.Send(&snp07v1.ChainEvent{Type: snp07v1.ChainEvent_CONNECTED, Height: 42})
}

func serve(t *testing.T, v *Verifier) (*fakeNSP, *grpc.ClientConn) {
	m, _ := good(t)
	nsp := &fakeNSP{tpl: m}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(v.UnaryInterceptor()), grpc.StreamInterceptor(v.StreamInterceptor()))
	snp07v1.RegisterTemplatesServer(srv, nsp)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	return nsp, conn
}

func TestAuthenticatedCalls(t *testing.T) {
	sk := newKey(t)
	pk, _ := utils.GetPublicKey(sk)
	nsp, conn := serve(t, &Verifier{BaseURL: nspURL})
	c := NewClient(conn, sk, nspURL)
	ctx := t.Context()

	ws, err := c.WorkStream(ctx, &snp07v1.WorkRequest{Chain: "12", Algorithm: "sha256d-aux", PayoutScript: []byte{0x51}})
	if err != nil {
		t.Fatal(err)
	}
	if tpl, err := ws.Recv(); err != nil || tpl.GetId() != "t1" {
		t.Fatal(tpl, err)
	}
	ce, err := c.ChainEvents(ctx, &snp07v1.ChainEventsRequest{Chain: "12"})
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := ce.Recv(); err != nil || ev.GetHeight() != 42 {
		t.Fatal(ev, err)
	}
	v, _ := loadVec(t)
	res, err := c.SubmitBlock(ctx, &snp07v1.BlockSubmission{TemplateId: "t1", Note: unhex(t, v.Note.Record)})
	if err != nil || !res.GetAccepted() || res.GetBlock() != v.Note.H {
		t.Fatal(res, err)
	}
	if _, err := c.SubmitBlock(ctx, &snp07v1.BlockSubmission{TemplateId: "gone", Note: unhex(t, v.Note.Record)}); status.Code(err) != codes.NotFound {
		t.Fatal(err)
	}
	if _, err := c.SubmitBlock(ctx, &snp07v1.BlockSubmission{TemplateId: "t1", Note: []byte("not a note")}); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	if len(nsp.seen) != 5 {
		t.Fatal(nsp.seen)
	}
	for _, k := range nsp.seen {
		if k != pk {
			t.Fatalf("client key %q, want %q", k, pk)
		}
	}
	// An empty request still carries a payload tag over its (empty) serialization.
	if _, err := c.WorkStream(ctx, &snp07v1.WorkRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestRefusedCalls(t *testing.T) {
	sk := newKey(t)
	_, conn := serve(t, &Verifier{BaseURL: nspURL})
	raw := snp07v1.NewTemplatesClient(conn)
	ctx := t.Context()
	req := &snp07v1.BlockSubmission{TemplateId: "t1", Note: []byte{1}}
	now := time.Now()
	unauth := func(name string, ctx context.Context) {
		t.Helper()
		_, err := raw.SubmitBlock(ctx, req)
		if status.Code(err) != codes.Unauthenticated {
			t.Errorf("%s: %v", name, err)
		}
	}
	unauth("no metadata", ctx)
	unauth("not Nostr", metadata.AppendToOutgoingContext(ctx, MetadataKey, "Bearer x"))
	wrongURL, _ := WithAuth(ctx, sk, "https://other.example", snp07v1.Templates_SubmitBlock_FullMethodName, req, now)
	unauth("wrong url", wrongURL)
	wrongMethod, _ := WithAuth(ctx, sk, nspURL, snp07v1.Templates_WorkStream_FullMethodName, req, now)
	unauth("u of another method", wrongMethod)
	wrongPayload, _ := WithAuth(ctx, sk, nspURL, snp07v1.Templates_SubmitBlock_FullMethodName, &snp07v1.BlockSubmission{TemplateId: "t2"}, now)
	unauth("payload of another message", wrongPayload)
	old, _ := WithAuth(ctx, sk, nspURL, snp07v1.Templates_SubmitBlock_FullMethodName, req, now.Add(-2*time.Minute))
	unauth("expired", old)
	twice, _ := WithAuth(ctx, sk, nspURL, snp07v1.Templates_SubmitBlock_FullMethodName, req, now)
	twice, _ = WithAuth(twice, sk, nspURL, snp07v1.Templates_SubmitBlock_FullMethodName, req, now)
	unauth("two authorizations", twice)

	// A streaming call is refused when its request is received, with the same code.
	streamCtx, _ := WithAuth(ctx, sk, nspURL, snp07v1.Templates_WorkStream_FullMethodName, &snp07v1.WorkRequest{Chain: "a"}, now)
	ws, err := raw.WorkStream(streamCtx, &snp07v1.WorkRequest{Chain: "b"})
	if err == nil {
		_, err = ws.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatal("stream with a wrong payload", err)
	}
}

func TestAuthorizeHook(t *testing.T) {
	sk := newKey(t)
	_, conn := serve(t, &Verifier{BaseURL: nspURL, Now: time.Now, Authorize: func(context.Context, string) error {
		return status.Error(codes.PermissionDenied, "not on the list")
	}})
	c := NewClient(conn, sk, nspURL)
	c.Now = time.Now
	if _, err := c.SubmitBlock(t.Context(), &snp07v1.BlockSubmission{}); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	ce, err := c.ChainEvents(t.Context(), &snp07v1.ChainEventsRequest{})
	if err == nil {
		_, err = ce.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	if _, ok := ClientKey(context.Background()); ok {
		t.Fatal("no key outside a call")
	}
	// A bad secret key fails before any call.
	bad := NewClient(conn, "zz", nspURL)
	if _, err := bad.SubmitBlock(t.Context(), &snp07v1.BlockSubmission{}); err == nil || errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := bad.WorkStream(t.Context(), &snp07v1.WorkRequest{}); err == nil {
		t.Fatal("bad key stream")
	}
	if _, err := bad.ChainEvents(t.Context(), &snp07v1.ChainEventsRequest{}); err == nil {
		t.Fatal("bad key stream")
	}
}

func TestAuthEventShape(t *testing.T) {
	sk := newKey(t)
	ev, err := AuthEvent(sk, nspURL, snp07v1.Templates_ChainEvents_FullMethodName, &snp07v1.ChainEventsRequest{Chain: "x"}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != 27235 || tagValue(ev, "u") != nspURL+"/snp07.v1.Templates/ChainEvents" ||
		tagValue(ev, "method") != "POST" || hasTag(ev, "payload") {
		t.Fatal(ev)
	}
	ev, _ = AuthEvent(sk, nspURL, snp07v1.Templates_WorkStream_FullMethodName, &snp07v1.WorkRequest{Chain: "x"}, time.Unix(1, 0))
	if !hasTag(ev, "payload") {
		t.Fatal("WorkRequest needs a payload tag")
	}
}

func TestSignerClient(t *testing.T) {
	sk := newKey(t)
	pk, _ := utils.GetPublicKey(sk)
	key, err := keys.NewSecret(unhex(t, sk))
	if err != nil {
		t.Fatal(err)
	}
	sign := &countingSigner{Signer: key}
	nsp, conn := serve(t, &Verifier{BaseURL: nspURL})
	c := NewClientWithSigner(conn, sign, nspURL)
	ws, err := c.WorkStream(t.Context(), &snp07v1.WorkRequest{Chain: "12", Algorithm: "sha256d-aux"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Recv(); err != nil {
		t.Fatal(err)
	}
	v, _ := loadVec(t)
	if res, err := c.SubmitBlock(t.Context(), &snp07v1.BlockSubmission{TemplateId: "t1", Note: unhex(t, v.Note.Record)}); err != nil || !res.GetAccepted() {
		t.Fatal(res, err)
	}
	ce, err := c.ChainEvents(t.Context(), &snp07v1.ChainEventsRequest{Chain: "12"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ce.Recv(); err != nil {
		t.Fatal(err)
	}
	if sign.n != 3 || len(nsp.seen) != 3 || nsp.seen[0] != pk || nsp.seen[2] != pk {
		t.Fatal(sign.n, nsp.seen)
	}
	// The signer's event has the raw-key event's tags (and so its id).
	now := time.Unix(1731000000, 0)
	msg := &snp07v1.WorkRequest{Chain: "x"}
	raw, _ := AuthEvent(sk, nspURL, snp07v1.Templates_WorkStream_FullMethodName, msg, now)
	ev, err := AuthEventWith(t.Context(), sign, nspURL, snp07v1.Templates_WorkStream_FullMethodName, msg, now)
	if err != nil || !reflect.DeepEqual(ev, raw) || len(ev.Tags) != 3 {
		t.Fatal(ev, raw, err)
	}
	// A failing signer surfaces its error and sends nothing.
	boom := errors.New("keyring locked")
	failing := NewClientWithSigner(conn, failingSigner{key.PubKey(), boom}, nspURL)
	if _, err := failing.SubmitBlock(t.Context(), &snp07v1.BlockSubmission{TemplateId: "t1"}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := failing.WorkStream(t.Context(), &snp07v1.WorkRequest{}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := failing.ChainEvents(t.Context(), &snp07v1.ChainEventsRequest{}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := WithAuthSigner(t.Context(), failingSigner{key.PubKey(), boom}, nspURL, "/m", nil, now); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if len(nsp.seen) != 3 {
		t.Fatal("a call went out unsigned", nsp.seen)
	}
}

// newKey returns a fresh secret key, 64 hex digits.
func newKey(t *testing.T) string {
	t.Helper()
	k, err := utils.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// countingSigner counts the events it signs.
type countingSigner struct {
	keys.Signer
	n int
}

func (s *countingSigner) Sign(ctx context.Context, ev *nip01.Event) error {
	s.n++
	return s.Signer.Sign(ctx, ev)
}

// failingSigner is a key that cannot sign, such as a locked keyring.
type failingSigner struct {
	pubkey string
	err    error
}

func (s failingSigner) PubKey() string                           { return s.pubkey }
func (s failingSigner) Sign(context.Context, *nip01.Event) error { return s.err }

// hasTag reports whether ev has a tag named name.
func hasTag(ev nip01.Event, name string) bool {
	_, ok := evt.First(&ev, name)
	return ok
}

// tagValue returns the value of ev's first tag named name, or "" when it has none.
func tagValue(ev nip01.Event, name string) string {
	if v, ok := evt.Value(&ev, name); ok {
		return v
	}
	return ""
}
