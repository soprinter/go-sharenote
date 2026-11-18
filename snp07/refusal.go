package snp07

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Domain is the google.rpc.ErrorInfo domain of every SNP-07 refusal.
const Domain = "snp07"

// Class fixes a client's reaction to a refusal (SNP-07 §Refusals).
type Class string

// The refusal classes.
const (
	ClassFault      Class = "fault"
	ClassIneligible Class = "ineligible"
	ClassConfig     Class = "config"
)

// The v1 refusal codes.
const (
	CodeSubscriptionEnded  = "subscription-ended"
	CodeVersionNotAccepted = "version-not-accepted"
	CodeKeyBlocked         = "key-blocked"
	CodeGroupUnknown       = "group-unknown"
	CodeGroupWithdrawn     = "group-withdrawn"
	CodeChainNotOffered    = "chain-not-offered"
	CodeAddressInvalid     = "address-invalid"
	CodeCapacityFull       = "capacity-full"
	CodeRateLimited        = "rate-limited"
	CodeStreamReplaced     = "stream-replaced"
	CodeDegraded           = "degraded"
	CodeSelfCheckFailed    = "self-check-failed"
	CodeDraining           = "draining"
	CodeInstanceUnsynced   = "instance-unsynced"
	CodeUnavailableStorage = "unavailable-storage"
	CodeAuthInvalid        = "auth-invalid"
	CodeAuthReplayed       = "auth-replayed"
	CodeTemplateUnknown    = "template-unknown"
	CodeBlockMalformed     = "block-malformed"
	CodeCoinbaseMismatch   = "coinbase-mismatch"
	CodeTargetNotMet       = "target-not-met"
	CodeBlockUnknown       = "block-unknown"
	CodeBlockExpired       = "block-expired"
	CodeRefusedFault       = "refused-fault"
	CodeRefusedIneligible  = "refused-ineligible"
	CodeRefusedConfig      = "refused-config"
)

type codeInfo struct {
	grpc  codes.Code
	class Class
}

// v1Codes is the append-only v1 table: each code's gRPC status and default class.
var v1Codes = map[string]codeInfo{
	CodeSubscriptionEnded:  {codes.PermissionDenied, ClassIneligible},
	CodeVersionNotAccepted: {codes.FailedPrecondition, ClassConfig},
	CodeKeyBlocked:         {codes.PermissionDenied, ClassIneligible},
	CodeGroupUnknown:       {codes.InvalidArgument, ClassConfig},
	CodeGroupWithdrawn:     {codes.FailedPrecondition, ClassIneligible},
	CodeChainNotOffered:    {codes.InvalidArgument, ClassConfig},
	CodeAddressInvalid:     {codes.InvalidArgument, ClassConfig},
	CodeCapacityFull:       {codes.ResourceExhausted, ClassIneligible},
	CodeRateLimited:        {codes.ResourceExhausted, ClassFault},
	CodeStreamReplaced:     {codes.Canceled, ClassFault},
	CodeDegraded:           {codes.Unavailable, ClassIneligible},
	CodeSelfCheckFailed:    {codes.Unavailable, ClassFault},
	CodeDraining:           {codes.Unavailable, ClassFault},
	CodeInstanceUnsynced:   {codes.Unavailable, ClassFault},
	CodeUnavailableStorage: {codes.Unavailable, ClassFault},
	CodeAuthInvalid:        {codes.Unauthenticated, ClassConfig},
	CodeAuthReplayed:       {codes.Unauthenticated, ClassFault},
	CodeTemplateUnknown:    {codes.NotFound, ClassFault},
	CodeBlockMalformed:     {codes.InvalidArgument, ClassConfig},
	CodeCoinbaseMismatch:   {codes.InvalidArgument, ClassConfig},
	CodeTargetNotMet:       {codes.InvalidArgument, ClassConfig},
	CodeBlockUnknown:       {codes.NotFound, ClassConfig},
	CodeBlockExpired:       {codes.NotFound, ClassConfig},
	CodeRefusedFault:       {codes.Unavailable, ClassFault},
	CodeRefusedIneligible:  {codes.FailedPrecondition, ClassIneligible},
	CodeRefusedConfig:      {codes.FailedPrecondition, ClassConfig},
}

// V1Codes returns the v1 refusal codes, sorted.
func V1Codes() []string { return slices.Sorted(maps.Keys(v1Codes)) }

// IsV1Code reports whether code is in the v1 table.
func IsV1Code(code string) bool { _, ok := v1Codes[code]; return ok }

// postV1 is the feature table's codes: a code added after v1, the feature that names it and its class. Empty in v1.
var postV1 = map[string]struct {
	feature string
	class   Class
}{}

// ClassOf returns the class a client reacts by for code, with the refusal's metadata: a code it does not know is a
// fault, and metadata.class is never read (SNP-07 §Refusals). group-unknown with why = served-elsewhere is a fault.
// rate-limited is a fault: on WorkStream its retry_after is capped at 60 s, on other calls the client retries after
// it, and on SubmitBlock it follows the resubmit rule instead (the caller's per-method reaction).
func ClassOf(code string, md map[string]string) Class {
	info, ok := v1Codes[code]
	if !ok {
		return ClassFault
	}
	if code == CodeGroupUnknown && md["why"] == "served-elsewhere" {
		return ClassFault
	}
	return info.class
}

// Downgrade returns the code an NSP sends to a client with features: the code itself when it is v1 or the client
// named its feature, else refused-<class> of the code's class (SNP-07 §Negotiation).
func Downgrade(code string, features []string) string {
	if IsV1Code(code) {
		return code
	}
	p, ok := postV1[code]
	if ok && slices.Contains(features, p.feature) {
		return code
	}
	class := ClassFault
	if ok {
		class = p.class
	}
	return "refused-" + string(class)
}

// Refusal is an SNP-07 refusal: a code, its parameters, a human message and, on a SubmitBlock refusal after the
// proof-of-work check, the receipt signed for it.
type Refusal struct {
	Code     string
	Metadata map[string]string
	Message  string
	Receipt  *snp07v1.SubmitReceipt

	afterPoW bool // set by CheckBlock for a refusal after the proof-of-work check (Signable)
}

func (r *Refusal) Error() string { return fmt.Sprintf("snp07: %s: %s", r.Code, r.Message) }

// NewRefusal returns a refusal of code with metadata as alternating key, value strings.
func NewRefusal(code, message string, kv ...string) *Refusal {
	md := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		md[kv[i]] = kv[i+1]
	}
	return &Refusal{Code: code, Metadata: md, Message: message}
}

// GRPCStatus encodes the refusal as a gRPC status with an ErrorInfo{domain snp07, reason code, metadata} — the
// metadata with class, for display — and the receipt as a second detail when set. An unknown code gets UNAVAILABLE.
func (r *Refusal) GRPCStatus() *status.Status {
	info, ok := v1Codes[r.Code]
	c := codes.Unavailable
	if ok {
		c = info.grpc
	}
	md := maps.Clone(r.Metadata)
	if md == nil {
		md = map[string]string{}
	}
	md["class"] = string(ClassOf(r.Code, r.Metadata))
	st := status.New(c, r.Message)
	var out *status.Status
	var err error
	if r.Receipt != nil {
		out, err = st.WithDetails(&errdetails.ErrorInfo{Domain: Domain, Reason: r.Code, Metadata: md}, r.Receipt)
	} else {
		out, err = st.WithDetails(&errdetails.ErrorInfo{Domain: Domain, Reason: r.Code, Metadata: md})
	}
	if err != nil {
		return st
	}
	return out
}

// ErrNotRefusal is returned by ParseRefusal for an error that carries no snp07 ErrorInfo.
var ErrNotRefusal = errors.New("snp07: not an SNP-07 refusal")

// ParseRefusal reads an SNP-07 refusal from a gRPC error: the snp07 ErrorInfo's reason and metadata (class
// dropped: a client reacts by ClassOf), the message, and a SubmitReceipt detail when one is attached.
func ParseRefusal(err error) (*Refusal, error) {
	st, ok := status.FromError(err)
	if !ok || st == nil {
		return nil, ErrNotRefusal
	}
	var r *Refusal
	var receipt *snp07v1.SubmitReceipt
	for _, d := range st.Details() {
		switch x := d.(type) {
		case *errdetails.ErrorInfo:
			if x.GetDomain() == Domain && r == nil {
				md := maps.Clone(x.GetMetadata())
				delete(md, "class")
				r = &Refusal{Code: x.GetReason(), Metadata: md, Message: st.Message()}
			}
		case *snp07v1.SubmitReceipt:
			receipt = x
		}
	}
	if r == nil {
		return nil, ErrNotRefusal
	}
	r.Receipt = receipt
	return r, nil
}

// errorInfo is the ErrorInfo a BlockResult.auth_error carries.
func (r *Refusal) errorInfo() *errdetails.ErrorInfo {
	md := maps.Clone(r.Metadata)
	if md == nil {
		md = map[string]string{}
	}
	md["class"] = string(ClassOf(r.Code, r.Metadata))
	return &errdetails.ErrorInfo{Domain: Domain, Reason: r.Code, Metadata: md}
}

// AuthErrorInfo is the BlockResult.auth_error for an auth failure found after the block was submitted.
func AuthErrorInfo(r *Refusal) *errdetails.ErrorInfo { return r.errorInfo() }

// featureName checks a feature name "<snp>.<feature>".
func featureName(s string) bool {
	snp, f, ok := strings.Cut(s, ".")
	return ok && snp != "" && f != "" && !strings.ContainsAny(s, ", ")
}

// ParseFeatures reads the snp-features metadata header: comma-separated names; absent ⇒ the v1 set (empty). A
// malformed name is skipped.
func ParseFeatures(header string) []string {
	var out []string
	for _, f := range strings.Split(header, ",") {
		if f = strings.TrimSpace(f); featureName(f) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}
