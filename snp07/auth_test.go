package snp07_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

const endpoint = "https://nsp1.example.com"

type server struct {
	snp07v1.UnimplementedTemplatesServer
	auth chan *snp07.CallAuth
}

func (s *server) SubmitBlock(ctx context.Context, _ *snp07v1.BlockSubmission) (*snp07v1.BlockResult, error) {
	a, _ := snp07.CallAuthOf(ctx)
	s.auth <- a // the block would be submitted here, before the auth is known
	res := &snp07v1.BlockResult{}
	if _, r := a.Verify(); r != nil {
		res.AuthError = snp07.AuthErrorInfo(r)
	}
	return res, nil
}

func (s *server) ChainInfo(ctx context.Context, _ *snp07v1.ChainInfoRequest) (*snp07v1.ChainInfoResponse, error) {
	a, _ := snp07.CallAuthOf(ctx)
	s.auth <- a
	return &snp07v1.ChainInfoResponse{CreditCapSeconds: 31 * 86400}, nil
}

func (s *server) ChainEvents(m *snp07v1.ChainEventsRequest, st grpc.ServerStreamingServer[snp07v1.ChainEvent]) error {
	a, _ := snp07.CallAuthOf(st.Context())
	s.auth <- a
	return st.Send(&snp07v1.ChainEvent{Chain: m.GetGroup()})
}

func serve(t *testing.T, now time.Time) (*grpc.ClientConn, *server) {
	t.Helper()
	l := bufconn.Listen(1 << 20)
	srv := &server{auth: make(chan *snp07.CallAuth, 8)}
	v := &snp07.Verifier{
		Check:    snp07.AuthCheck{EndpointURL: endpoint, Replay: snp07.NewReplayGuard(0, nil), Now: func() time.Time { return now }, Started: now.Add(-time.Hour)},
		Deferred: map[string]bool{snp07v1.Templates_SubmitBlock_FullMethodName: true},
	}
	g := grpc.NewServer(v.ServerOptions()...)
	snp07v1.RegisterTemplatesServer(g, srv)
	go func() { _ = g.Serve(l) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return l.DialContext(ctx)
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, srv
}

func clientKey(t *testing.T) (*keys.Secret, string) {
	k, err := keys.NewSecret(snp07test.Client.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	return k, k.PubKey()
}

func TestAuthOverGRPC(t *testing.T) {
	now := nowT()
	conn, srv := serve(t, now)
	signer, pub := clientKey(t)
	c := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Features: []string{"snp07.client-tree"}, Now: func() time.Time { return now }}
	ctx := context.Background()

	// A unary call verified before its handler, with its features.
	if _, err := c.ChainInfo(ctx, &snp07v1.ChainInfoRequest{WithEvents: true}); err != nil {
		t.Fatal(err)
	}
	a := <-srv.auth
	if k, r := a.Verify(); r != nil || k != pub || len(a.Features) != 1 {
		t.Fatalf("%v %v %v", k, r, a.Features)
	}
	// A streaming call, verified when it opens.
	st, err := c.ChainEvents(ctx, &snp07v1.ChainEventsRequest{Group: "g"})
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := st.Recv(); err != nil || ev.GetChain() != "g" {
		t.Fatal(ev, err)
	}
	<-srv.auth
	// SubmitBlock reaches its handler before its auth is verified.
	f := honest(t)
	if res, err := c.SubmitBlock(ctx, f.Mine().Submission); err != nil || res.AuthError != nil {
		t.Fatal(res, err)
	}
	a = <-srv.auth
	if a.Claimed != pub {
		t.Fatal("admission key as read")
	}

	// Signed for another endpoint: refused with why = url, before the handler.
	bad := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: "https://nsp2.example.com", Now: func() time.Time { return now }}
	_, err = bad.ChainInfo(ctx, &snp07v1.ChainInfoRequest{})
	r, perr := snp07.ParseRefusal(err)
	if perr != nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != snp07.WhyURL || r.Metadata["server_time"] == "" {
		t.Fatal(r, perr, err)
	}
	if snp07.ClassOf(r.Code, r.Metadata) != snp07.ClassConfig {
		t.Fatal("auth-invalid is config")
	}
	// A deferred call with a bad clock: the block goes on, the answer carries auth_error.
	skew := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Now: func() time.Time { return now.Add(-2 * time.Minute) }}
	res, err := skew.SubmitBlock(ctx, f.Mine().Submission)
	if err != nil || res.GetAuthError().GetReason() != snp07.CodeAuthInvalid || res.GetAuthError().GetMetadata()["why"] != snp07.WhyClockSkew {
		t.Fatal(res, err)
	}
	<-srv.auth
	// The clock offset fixes it.
	skew.SetClockOffset(2*time.Minute + time.Second) // a second later than the first call: another event id
	if res, err := skew.SubmitBlock(ctx, f.Mine().Submission); err != nil || res.AuthError != nil {
		t.Fatal(res, err)
	}
	<-srv.auth
}

// TestAuthExactBytes: an event replayed, or sent with other bytes than it signs, is refused.
func TestAuthExactBytes(t *testing.T) {
	now := nowT()
	conn, _ := serve(t, now)
	signed := &snp07v1.ChainInfoRequest{Chains: []string{"flokicoin-regtest"}}
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	ev := snp07.AuthEvent(endpoint, snp07v1.Templates_ChainInfo_FullMethodName, body, now)
	if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		t.Fatal(err)
	}
	h, _ := nip98.AuthHeader(ev)
	call := func(m *snp07v1.ChainInfoRequest) error {
		ctx := metadata.AppendToOutgoingContext(context.Background(), snp07.MetadataAuth, h)
		return conn.Invoke(ctx, snp07v1.Templates_ChainInfo_FullMethodName, m, new(snp07v1.ChainInfoResponse))
	}
	// Other bytes under the same event: payload-mismatch.
	if r, _ := snp07.ParseRefusal(call(&snp07v1.ChainInfoRequest{Chains: []string{"dogecoin-regtest"}})); r == nil || r.Metadata["why"] != snp07.WhyPayloadMismatch {
		t.Fatal("other bytes accepted:", r)
	}
	if err := call(signed); err != nil {
		t.Fatal("first use refused:", err)
	}
	if r, _ := snp07.ParseRefusal(call(signed)); r == nil || r.Code != snp07.CodeAuthReplayed || r.Metadata["server_time"] == "" {
		t.Fatal("replay accepted:", r)
	}
	// No auth at all.
	err := conn.Invoke(context.Background(), snp07v1.Templates_ChainInfo_FullMethodName, signed, new(snp07v1.ChainInfoResponse))
	if r, _ := snp07.ParseRefusal(err); r == nil || r.Code != snp07.CodeAuthInvalid {
		t.Fatal("no auth accepted:", err)
	}
}

func TestClockOffset(t *testing.T) {
	local := time.Unix(1000, 0)
	if d := snp07.ClockOffset(1_030_000, local, 200*time.Millisecond); d != 30*time.Second+100*time.Millisecond {
		t.Fatal(d)
	}
}
