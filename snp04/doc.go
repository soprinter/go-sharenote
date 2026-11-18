// Package snp04 implements SNP-04, Work Offer: the signed kind:1726 offer (build, parse, the validity rules), the
// binding it rewards (its own id, a target event, or events of a `via` kind referencing the target), the checks a
// note must pass to answer it, and contributions — each worker's total weight, each note once — with the reward
// split of SNP-01. An offer's pricing (pot or per_note, or a case a reader does not know and so counts on no pay
// from) and its stratum endpoints; per_note periods and the cap spent in list order (SpendCap, PartAmounts, in units
// of 1/W(z) of the method's unit); an ln: guest's pay (LnGuestPay); a guest's username (ParseUsername) and options
// (ParseOptions).
package snp04
