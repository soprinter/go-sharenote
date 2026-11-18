package types

import "errors"

// The stable error codes of sharenote.types.v1 (SNP-03 §Shared types, Error codes): what ErrorCode returns, the
// names types.json gives, and the `why` an `address-invalid` refusal carries (SNP-07 §Refusals).
const (
	CodeMarkerPayload  = "marker_payload"
	CodeAddressType    = "address_type"
	CodeAddress        = "address"
	CodePayoutScript   = "payout_script"
	CodeAmountMixed    = "amount_mixed"
	CodeAmountRange    = "amount_range"
	CodeAmount         = "amount"
	CodeChainID        = "chain_id"
	CodeUnknownChain   = "unknown_chain"
	CodeGroupRole      = "group_role"
	CodeParentGate     = "parent_gate"
	CodeGroupDuplicate = "group_duplicate"
	CodeGroupNetwork   = "group_network"
	CodeGroupAlgorithm = "group_algorithm"
	CodeChainIDAlias   = "chain_id_alias"
	CodeAuxSeparation  = "aux_separation"
)

// errorCodes maps each sentinel to its code, in the order ErrorCode tries them: the most specific first (a marker in
// a hash is also an address the chain does not accept; an address type is also not an address of the chain).
var errorCodes = []struct {
	err  error
	code string
}{
	{ErrMarkerPayload, CodeMarkerPayload}, {ErrAddressType, CodeAddressType}, {ErrAddress, CodeAddress},
	{ErrPayoutScript, CodePayoutScript}, {ErrAmountMixed, CodeAmountMixed}, {ErrAmountRange, CodeAmountRange},
	{ErrAmount, CodeAmount}, {ErrChainID, CodeChainID}, {ErrUnknownChain, CodeUnknownChain}, {ErrGroupRole, CodeGroupRole},
	{ErrParentGate, CodeParentGate}, {ErrGroupDuplicate, CodeGroupDuplicate}, {ErrGroupNetwork, CodeGroupNetwork},
	{ErrGroupAlgorithm, CodeGroupAlgorithm}, {ErrChainIDAlias, CodeChainIDAlias}, {ErrAuxSeparation, CodeAuxSeparation},
}

// ErrorCode returns the stable code of an error this package returned ("" for nil or an error it did not return): a
// UI keys its message by it, and nspd fills `address-invalid.why` with it. The order of errors.Is is the package's,
// so a caller never re-derives it.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	for _, c := range errorCodes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return ""
}
