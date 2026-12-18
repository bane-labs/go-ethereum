package dbft

import (
	"bytes"
	"fmt"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/crypto/tpke"
	"github.com/ethereum/go-ethereum/log"
	"github.com/nspcc-dev/dbft"
)

var _ dbft.PreBlock[common.Hash, *types.Transaction] = (*PreBlock)(nil)

// PreBlock is a wrapper around Eth block that implements [dbft.PreBlock] interface.
// It holds some initial proposed block's data as far as standard/encrypted
// transactions.
type PreBlock struct {
	header       *types.Header
	withdrawals  []*types.Withdrawal
	transactions []*types.Transaction
	// localShares holds serialized local V1 TPKE or V2 PQ decryption shares
	// containing current-round shares followed by previous-round shares.
	localShares []byte

	// envelopesV1 holds decoded legacy V1 BLS Envelopes (used before NeoXPQAMEV).
	envelopesV1 []envelopeDataV1
	// envelopesV2 holds decoded post-quantum V2 Envelopes (used from NeoXPQAMEV onward).
	envelopesV2 []envelopeDataV2

	// enforceECDSASignatures reflects whether dBFT uses backup multisignature
	// block signing scheme.
	enforceECDSASignatures bool
	// dkgRound is the index of DKG/PQ round for the current proposal according to
	// KeyManagement system contract.
	dkgRound uint32

	// Post-quantum Anti-MEV context (active starting from NeoXPQAMEVBlock).
	isPQ            bool
	pqCommitteeCurr *pqtpke.CommitteePublicKey
	pqCommitteePrev *pqtpke.CommitteePublicKey
	getPQSidecar    func(common.Hash) (*antimev.PQSidecarEntry, bool)
	txSigner        types.Signer

	// finalTransactions is the cached final list of transactions formed after TPKE/PQ
	// decryption of Envelopes content. This list includes both simple standard and
	// decrypted transactions.
	finalTransactions []*types.Transaction
	// final* fields below represent information got after finalTransactions
	// processing.
	finalState    *state.StateDB
	finalGASUsed  uint64
	finalReceipts []*types.Receipt
	finalBal      *bal.BlockAccessList
}

// envelopeCount returns the total number of parsed envelopes (V2 when isPQ, V1 otherwise).
func (p *PreBlock) envelopeCount() int {
	if p.isPQ {
		return len(p.envelopesV2)
	}
	return len(p.envelopesV1)
}

// envelopeTxIndex returns the block transaction index of the j-th parsed envelope.
func (p *PreBlock) envelopeTxIndex(j int) int {
	if p.isPQ {
		return p.envelopesV2[j].index
	}
	return p.envelopesV1[j].index
}

// Data implements [dbft.PreBlock] interface.
func (p *PreBlock) Data() []byte { return p.localShares }

// findLocalPQNodeID returns the 1-based committee NodeID matching ks's ML-KEM-768
// public key, or 0 if this validator is not in committee.
func findLocalPQNodeID(ks *antimev.PQKeyStore, committee *pqtpke.CommitteePublicKey) int {
	if ks == nil || !ks.IsLoaded() || committee == nil {
		return 0
	}
	pk, err := ks.PQKemPubKey()
	if err != nil {
		return 0
	}
	for _, n := range committee.Nodes {
		if bytes.Equal(n.KEMPK[:], pk) {
			return n.ID
		}
	}
	return 0
}

// SetData implements [dbft.PreBlock] interface.
func (p *PreBlock) SetData(pk dbft.PrivateKey) error {
	if p.isPQ {
		return p.setDataV2(pk)
	}
	return p.setDataV1(pk)
}

func (p *PreBlock) setDataV1(pk dbft.PrivateKey) error {
	var (
		sharesCurr []*tpke.DecryptionShare
		sharesPrev []*tpke.DecryptionShare
	)
	if !p.enforceECDSASignatures {
		var (
			encryptedKeysCurr = make([]*tpke.CipherText, 0, len(p.envelopesV1))
			encryptedKeysPrev []*tpke.CipherText
			err               error
		)
		for _, d := range p.envelopesV1 {
			if d.dkgRound == p.dkgRound {
				encryptedKeysCurr = append(encryptedKeysCurr, d.encryptedKey)
			} else {
				encryptedKeysPrev = append(encryptedKeysPrev, d.encryptedKey)
			}
		}

		// Use "try our best" approach and proceed without decryption if error happens.
		sharesCurr, err = pk.(*Signer).AmevKeystore.DecryptWithShare(encryptedKeysCurr)
		if err != nil {
			log.Error("failed to construct decryption shares for the current DKG round, skipping",
				"round", p.dkgRound,
				"error", err)
		}
		if p.dkgRound >= crossEpochDecryptionStartRound {
			sharesPrev, err = pk.(*Signer).AmevKeystore.DecryptWithReshare(encryptedKeysPrev)
			if err != nil {
				log.Error("failed to construct decryption shares for the previous DKG round, skipping",
					"round", p.dkgRound-1,
					"error", err)
			}
		}
	}

	p.localShares = encodeSharesV1(sharesCurr, sharesPrev)
	return nil
}

func (p *PreBlock) setDataV2(pk dbft.PrivateKey) error {
	var (
		sharesCurr [][pqtpke.VerifiableDecryptionShareBytes]byte
		sharesPrev [][pqtpke.VerifiableDecryptionShareBytes]byte
	)
	ks := pk.(*Signer).PQKeystore
	nodeIDCurr := findLocalPQNodeID(ks, p.pqCommitteeCurr)
	nodeIDPrev := findLocalPQNodeID(ks, p.pqCommitteePrev)

	var currEnvs, prevEnvs []*pqtpke.VerifiableEnvelope
	for _, d := range p.envelopesV2 {
		if d.entry == nil || d.entry.Envelope == nil {
			continue
		}
		if d.header.Epoch == p.dkgRound {
			currEnvs = append(currEnvs, d.entry.Envelope)
		} else {
			prevEnvs = append(prevEnvs, d.entry.Envelope)
		}
	}

	if len(currEnvs) > 0 && nodeIDCurr > 0 {
		sharesCurr = make([][pqtpke.VerifiableDecryptionShareBytes]byte, 0, len(currEnvs))
		for _, env := range currEnvs {
			share, err := ks.PQDecryptShare(nodeIDCurr, p.pqCommitteeCurr, env)
			if err != nil {
				log.Error("failed to construct PQ decryption share for current round, skipping",
					"round", p.dkgRound, "nodeID", nodeIDCurr, "error", err)
				sharesCurr = nil
				break
			}
			sharesCurr = append(sharesCurr, share.MarshalSharePayload())
		}
	}

	if len(prevEnvs) > 0 && nodeIDPrev > 0 && p.dkgRound >= crossEpochDecryptionStartRound {
		sharesPrev = make([][pqtpke.VerifiableDecryptionShareBytes]byte, 0, len(prevEnvs))
		for _, env := range prevEnvs {
			share, err := ks.PQDecryptShare(nodeIDPrev, p.pqCommitteePrev, env)
			if err != nil {
				log.Error("failed to construct PQ decryption share for previous round, skipping",
					"round", p.dkgRound-1, "nodeID", nodeIDPrev, "error", err)
				sharesPrev = nil
				break
			}
			sharesPrev = append(sharesPrev, share.MarshalSharePayload())
		}
	}

	p.localShares = encodeSharesV2(sharesCurr, sharesPrev)
	return nil
}

// Verify implements [dbft.PreBlock] interface.
func (p *PreBlock) Verify(pub dbft.PublicKey, data []byte) error {
	if p.isPQ {
		sharesCurr, sharesPrev, err := decodeSharesV2(data)
		if err != nil {
			return fmt.Errorf("failed to decode V2 PQ decryption shares: %w", err)
		}
		n := len(sharesCurr) + len(sharesPrev)
		if n > len(p.envelopesV2) {
			return fmt.Errorf("invalid V2 PQ decryption shares count: expected not more than %d, got %d/%d", len(p.envelopesV2), len(sharesCurr), len(sharesPrev))
		}
		if n != len(p.envelopesV2) {
			log.Debug("some V2 PQ decryption shares are missing (e.g. rotated validator)",
				"validator", pub.(*PublicKey).Account,
				"expected", len(p.envelopesV2),
				"got for current round", len(sharesCurr),
				"got for previous round", len(sharesPrev))
		}
		return nil
	}

	sharesCurr, sharesPrev, err := decodeSharesV1(data)
	if err != nil {
		return fmt.Errorf("failed to decode V1 decryption shares: %w", err)
	}
	n := len(sharesCurr) + len(sharesPrev)
	if n > len(p.envelopesV1) {
		return fmt.Errorf("invalid V1 decryption shares count: expected not more than %d, got %d/%d", len(p.envelopesV1), len(sharesCurr), len(sharesPrev))
	}
	if n != len(p.envelopesV1) {
		log.Error("some V1 decryption shares are missing",
			"validator", pub.(*PublicKey).Account,
			"expected", len(p.envelopesV1),
			"got for current round", len(sharesCurr),
			"got for previous round", len(sharesPrev))
	}
	return nil
}

// Transactions implements [dbft.PreBlock] interface.
func (b *PreBlock) Transactions() []*types.Transaction {
	return b.transactions
}

// SetTransactions implements [dbft.PreBlock] interface. txx may contain encrypted
// Envelope transactions (V1 before NeoXPQAMEV, V2 from NeoXPQAMEV onward).
func (b *PreBlock) SetTransactions(txx []*types.Transaction) {
	b.transactions = txx
	if b.isPQ {
		var envelopes []envelopeDataV2
		for i, tx := range txx {
			if !antimev.IsEnvelopeV2(tx) || b.txSigner == nil {
				continue
			}
			d, err := decodeEnvelopeDataV2(tx, b.txSigner, b.getPQSidecar)
			if err != nil {
				// Missing sidecar or malformed V2 envelope; leave as fallback to GovReward.
				continue
			}
			if b.dkgRound == 0 || d.header.Epoch < max(1, b.dkgRound-1) || b.dkgRound < d.header.Epoch {
				continue
			}
			if d.header.Epoch == b.dkgRound && b.pqCommitteeCurr == nil {
				continue
			}
			if d.header.Epoch != b.dkgRound && b.pqCommitteePrev == nil {
				continue
			}
			d.index = i
			envelopes = append(envelopes, d)
		}
		b.envelopesV1 = nil
		b.envelopesV2 = envelopes
		return
	}

	var envelopes []envelopeDataV1
	if !b.enforceECDSASignatures {
		for i, tx := range txx {
			if !antimev.IsEnvelopeV1(tx) {
				continue
			}
			d, err := decodeEnvelopeDataV1(tx.Data())
			if err != nil {
				// Not a valid V1 Envelope; include as a simple transaction.
				continue
			}
			if b.dkgRound == 0 || d.dkgRound < max(1, b.dkgRound-1) || b.dkgRound < d.dkgRound {
				// Envelope not from current/previous DKG round, won't be decoded.
				continue
			}
			d.index = i
			envelopes = append(envelopes, d)
		}
	}
	b.envelopesV1 = envelopes
	b.envelopesV2 = nil
}

// ToEthBlock converts [dbft.PreBlock] to [types.Block].
func (b *PreBlock) ToEthBlock() *types.Block {
	// Uncles are always nil in dBFT-like consensus.
	return types.NewBlockWithHeader(b.header).WithBody(types.Body{Transactions: b.transactions, Withdrawals: b.withdrawals})
}
