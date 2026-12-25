package dbft

import (
	"bytes"
	"errors"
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
	isPQ             bool
	pqCommitteeCurr  *pqtpke.CommitteePublicKey
	pqLocalNodeID    int
	pqNodeIDByAddr   map[common.Address]int
	getPQSidecar     func(common.Hash) (*antimev.PQSidecarEntry, bool)
	txSigner         types.Signer
	missingPQSidecar bool

	// finalTransactions is the cached final list of transactions formed after TPKE/PQ
	// decryption of Envelopes content. This list includes both simple standard and
	// decrypted transactions.
	finalTransactions []*types.Transaction
	// final* fields below represent information got after finalTransactions
	// processing.
	finalState               *state.StateDB
	finalGASUsed             uint64
	finalReceipts            []*types.Receipt
	finalBal                 *bal.BlockAccessList
	confirmedPQSidecarHashes []common.Hash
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

// localPQKeyMatchesNode checks that nodeID is a valid 1-based committee NodeID
// and that ks's ML-KEM-768 public key matches committee.Nodes[nodeID-1].
func localPQKeyMatchesNode(ks *antimev.PQKeyStore, committee *pqtpke.CommitteePublicKey, nodeID int) bool {
	if ks == nil || !ks.IsLoaded() || committee == nil || nodeID < 1 || nodeID > len(committee.Nodes) {
		return false
	}
	pk, err := ks.PQKemPubKey()
	if err != nil {
		return false
	}
	node := committee.Nodes[nodeID-1]
	return node.ID == nodeID && bytes.Equal(node.KEMPK[:], pk)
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

		ks := pk.(*Signer).AmevKeystore
		if ks != nil {
			// Use "try our best" approach and proceed without decryption if error happens.
			if len(encryptedKeysCurr) > 0 {
				sharesCurr, err = ks.DecryptWithShare(encryptedKeysCurr)
				if err != nil {
					log.Error("failed to construct decryption shares for the current DKG round, skipping",
						"round", p.dkgRound,
						"error", err)
				}
			}
			if p.dkgRound >= crossEpochDecryptionStartRound && len(encryptedKeysPrev) > 0 {
				sharesPrev, err = ks.DecryptWithReshare(encryptedKeysPrev)
				if err != nil {
					log.Error("failed to construct decryption shares for the previous DKG round, skipping",
						"round", p.dkgRound-1,
						"error", err)
				}
			}
		}
	}

	p.localShares = encodeSharesV1(sharesCurr, sharesPrev)
	return nil
}

func (p *PreBlock) setDataV2(pk dbft.PrivateKey) error {
	var sharesCurr [][pqtpke.VerifiableDecryptionShareBytes]byte
	ks := pk.(*Signer).PQKeystore
	nodeIDCurr := p.pqLocalNodeID

	if len(p.envelopesV2) > 0 && localPQKeyMatchesNode(ks, p.pqCommitteeCurr, nodeIDCurr) {
		sharesCurr = make([][pqtpke.VerifiableDecryptionShareBytes]byte, 0, len(p.envelopesV2))
		for _, d := range p.envelopesV2 {
			if d.entry == nil || d.entry.Envelope == nil {
				sharesCurr = nil
				break
			}
			share, err := ks.PQDecryptShare(nodeIDCurr, p.pqCommitteeCurr, d.context, d.entry.Envelope)
			if err != nil {
				log.Error("failed to construct PQ decryption share for current round, skipping",
					"round", p.dkgRound, "nodeID", nodeIDCurr, "error", err)
				sharesCurr = nil
				break
			}
			sharesCurr = append(sharesCurr, share.MarshalSharePayload())
		}
	}

	p.localShares = encodeSharesV2(sharesCurr)
	return nil
}

// Verify implements [dbft.PreBlock] interface.
func (p *PreBlock) Verify(pub dbft.PublicKey, data []byte) error {
	valAddr := pub.(*PublicKey).Account
	if p.isPQ {
		sharesCurr, err := decodeSharesV2(data)
		if err != nil {
			return fmt.Errorf("failed to decode V2 PQ decryption shares: %w", err)
		}
		if len(sharesCurr) != 0 && len(sharesCurr) != len(p.envelopesV2) {
			return fmt.Errorf("invalid V2 PQ decryption shares count: expected 0 or %d, got %d", len(p.envelopesV2), len(sharesCurr))
		}
		if len(sharesCurr) == 0 {
			if len(p.envelopesV2) > 0 {
				log.Error("some V2 PQ decryption shares are missing",
					"validator", valAddr,
					"expected", len(p.envelopesV2),
					"got", 0)
			}
			return nil
		}
		if p.pqCommitteeCurr == nil {
			return fmt.Errorf("unexpected V2 PQ decryption shares without active committee")
		}
		nodeID, ok := p.pqNodeIDByAddr[valAddr]
		if !ok || nodeID <= 0 {
			return fmt.Errorf("unknown PQ committee node ID for validator %s", valAddr)
		}
		for i, d := range p.envelopesV2 {
			if d.entry == nil || d.entry.Envelope == nil {
				return fmt.Errorf("missing PQ sidecar for envelope %d during share verification", i)
			}
			sh, err := pqtpke.UnmarshalSharePayload(nodeID, sharesCurr[i][:])
			if err != nil {
				return fmt.Errorf("invalid V2 PQ share payload for envelope %d: %w", i, err)
			}
			if err := pqtpke.VerifyDecryptionShare(p.pqCommitteeCurr, d.entry.Envelope, d.context, sh); err != nil {
				return fmt.Errorf("V2 PQ share verification failed for validator %s envelope %d: %w", valAddr, i, err)
			}
		}
		return nil
	}

	sharesCurr, sharesPrev, err := decodeSharesV1(data)
	if err != nil {
		return fmt.Errorf("failed to decode V1 decryption shares: %w", err)
	}
	var expectedCurr, expectedPrev int
	for _, d := range p.envelopesV1 {
		if d.dkgRound == p.dkgRound {
			expectedCurr++
		} else {
			expectedPrev++
		}
	}
	if len(sharesCurr) != 0 && len(sharesCurr) != expectedCurr {
		return fmt.Errorf("invalid V1 current-round decryption shares count: expected 0 or %d, got %d", expectedCurr, len(sharesCurr))
	}
	if len(sharesPrev) != 0 && len(sharesPrev) != expectedPrev {
		return fmt.Errorf("invalid V1 previous-round decryption shares count: expected 0 or %d, got %d", expectedPrev, len(sharesPrev))
	}
	if len(sharesCurr)+len(sharesPrev) != len(p.envelopesV1) {
		log.Error("some V1 decryption shares are missing",
			"validator", valAddr,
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
		b.missingPQSidecar = false
		if b.dkgRound > 0 && b.pqCommitteeCurr != nil {
			for i, tx := range txx {
				if !antimev.IsEnvelopeV2(tx) || b.txSigner == nil {
					continue
				}
				hdr, err := antimev.DecodeEnvelopeV2(tx)
				if err != nil || hdr.Epoch != b.dkgRound {
					// Malformed or cross-epoch V2 envelopes deterministically fall back to GovReward.
					continue
				}
				d, err := decodeEnvelopeDataV2(tx, b.txSigner, b.getPQSidecar)
				if err != nil {
					if errors.Is(err, antimev.ErrPQSidecarNotFound) {
						b.missingPQSidecar = true
					}
					continue
				}
				d.index = i
				envelopes = append(envelopes, d)
			}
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
