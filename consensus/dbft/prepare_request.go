package dbft

import (
	"io"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/nspcc-dev/dbft"
)

// prepareRequest represents dBFT prepareRequest message.
type prepareRequest struct {
	SealingProposal *types.Header
	Txs             []*types.Transaction

	// Fields that should be included into PrepareRequest for its verification for
	// pre-NeoXAMEV fork. Starting from NeoXAMEV+1 height these fields are filled
	// only if multisignature signing scheme is enforced.
	ParentSealHashV0 common.Hash
	ParentExtra      []byte

	// Auxiliary fields for incoming prepareRequest filled in during its verification
	// and used by the dBFT library.
	missingTxs        map[common.Hash]int      // mapping from the missing transaction hash to its index in the list of proposed transactions.
	missingBlobs      map[common.Hash]struct{} // a map of missing blob commitment hashes.
	missingPQSidecars map[common.Hash]struct{} // a map of missing PQ envelope sidecar hashes.
}

var _ dbft.PrepareRequest[common.Hash, *types.Transaction] = (*prepareRequest)(nil)

// Timestamp implements the payload.PrepareRequest interface.
func (p *prepareRequest) Timestamp() uint64 { return p.SealingProposal.Time * NsInS }

// Nonce implements the payload.PrepareRequest interface.
func (p *prepareRequest) Nonce() uint64 { return 0 }

// Transactions implements the payload.PrepareRequest interface.
func (p *prepareRequest) Transactions() ([]*types.Transaction, map[common.Hash]int) {
	return p.Txs, p.missingTxs
}

// prepareRequestAux represents an auxiluary structure for RLP prepareRequest
// marshalling. It holds dBFT prepareRequest message with the full list of transactions.
type prepareRequestAux struct {
	SealingProposal *types.Header
	Txs             []*types.Transaction

	// Fields that should be included into PrepareRequest for its verification for
	// pre-NeoXAMEV fork. Starting from NeoXAMEV+1 height these fields are filled
	// only if multisignature signing scheme is enforced, hence marked as optional
	// for RLP serialization.
	ParentSealHashV0 common.Hash `rlp:"optional"`
	ParentExtra      []byte      `rlp:"optional"`
}

// DecodeRLP decodes prepareRequest from RLP.
func (m *prepareRequest) DecodeRLP(s *rlp.Stream) error {
	var aux prepareRequestAux
	if err := s.Decode(&aux); err != nil {
		return err
	}
	m.SealingProposal = aux.SealingProposal
	m.Txs = aux.Txs
	m.ParentSealHashV0 = aux.ParentSealHashV0
	m.ParentExtra = aux.ParentExtra
	return nil
}

// EncodeRLP serializes prepareRequest as RLP.
func (m *prepareRequest) EncodeRLP(w io.Writer) error {
	return rlp.Encode(w, &prepareRequestAux{
		SealingProposal:  m.SealingProposal,
		Txs:              m.Txs,
		ParentSealHashV0: m.ParentSealHashV0,
		ParentExtra:      m.ParentExtra,
	})
}
