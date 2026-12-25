package dbft

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/types"
	dbftproto "github.com/ethereum/go-ethereum/eth/protocols/dbft"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/nspcc-dev/dbft"
)

type (
	// recoveryMessage represents dBFT Recovery message.
	recoveryMessage struct {
		// version holds a version of block Extra data at the recoveryMessage's
		// height. This field is filled manually either in
		// [dbft.WithNewRecoveryMessage] callback or based on the consensus [message]
		// height during [message] RLP decoding.
		version dbftutil.ExtraVersion

		PreparationPayloads []*preparationCompact
		PreCommitPayloads   []*preCommitCompact
		CommitPayloads      []*commitCompact
		ChangeViewPayloads  []*changeViewCompact
		PreparationHashExt  *common.Hash
		PrepareRequest      *message
	}

	// recoveryMessageAux is an auxiliary structure for recoveryMessage RLP encoding.
	recoveryMessageAux struct {
		PreparationPayloads []*preparationCompact
		CommitPayloads      []*commitCompact
		ChangeViewPayloads  []*changeViewCompact
		PreparationHashExt  *common.Hash        `rlp:"optional"`
		PrepareRequest      *message            `rlp:"optional"`
		PreCommitPayloads   []*preCommitCompact `rlp:"optional"`
	}

	changeViewCompact struct {
		ValidatorIndex     uint8
		OriginalViewNumber byte
		Timestamp          uint64
		InvocationScript   []byte
	}

	preCommitCompact struct {
		ViewNumber       byte
		ValidatorIndex   uint8
		Data             []byte
		InvocationScript []byte
	}

	commitCompact struct {
		ViewNumber       byte
		ValidatorIndex   uint8
		Signature        []byte
		InvocationScript []byte
	}

	preparationCompact struct {
		ValidatorIndex   uint8
		InvocationScript []byte
	}
)

// maxRecoveryPayloads bounds the number of compact payloads in a recovery message
// (ValidatorIndex is uint8, so at most 256 validators can exist).
const maxRecoveryPayloads = 256

var _ dbft.RecoveryMessage[common.Hash, *types.Transaction] = (*recoveryMessage)(nil)

// AddPayload implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) AddPayload(p dbft.ConsensusPayload[common.Hash, *types.Transaction]) {
	validator := uint8(p.ValidatorIndex())

	switch p.Type() {
	case dbft.PrepareRequestType:
		m.PrepareRequest = &message{
			Type:       prepareRequestType,
			BlockIndex: uint64(p.Height()),
			ViewNumber: p.ViewNumber(),
			msgPayload: p.GetPrepareRequest().(*prepareRequest),
		}
		h := p.Hash()
		m.PreparationHashExt = &h
		m.PreparationPayloads = append(m.PreparationPayloads, &preparationCompact{
			ValidatorIndex:   validator,
			InvocationScript: p.(*Payload).Witness,
		})
	case dbft.PrepareResponseType:
		m.PreparationPayloads = append(m.PreparationPayloads, &preparationCompact{
			ValidatorIndex:   validator,
			InvocationScript: p.(*Payload).Witness,
		})

		if m.PreparationHashExt == nil {
			h := p.GetPrepareResponse().PreparationHash()
			m.PreparationHashExt = &h
		}
	case dbft.ChangeViewType:
		m.ChangeViewPayloads = append(m.ChangeViewPayloads, &changeViewCompact{
			ValidatorIndex:     validator,
			OriginalViewNumber: p.ViewNumber(),
			Timestamp:          p.GetChangeView().(*changeView).TimestampExt,
			InvocationScript:   p.(*Payload).Witness,
		})
	case dbft.PreCommitType:
		m.PreCommitPayloads = append(m.PreCommitPayloads, &preCommitCompact{
			ValidatorIndex:   validator,
			ViewNumber:       p.ViewNumber(),
			Data:             p.GetPreCommit().(*preCommit).dataExt,
			InvocationScript: p.(*Payload).Witness,
		})
	case dbft.CommitType:
		m.CommitPayloads = append(m.CommitPayloads, &commitCompact{
			ValidatorIndex:   validator,
			ViewNumber:       p.ViewNumber(),
			Signature:        p.GetCommit().(*commit).signature,
			InvocationScript: p.(*Payload).Witness,
		})
	}
}

// GetPrepareRequest implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) GetPrepareRequest(p dbft.ConsensusPayload[common.Hash, *types.Transaction], validators []dbft.PublicKey, primary uint16) dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	if m.PrepareRequest == nil {
		return nil
	}

	var compact *preparationCompact
	for _, p := range m.PreparationPayloads {
		if p != nil && p.ValidatorIndex == uint8(primary) {
			compact = p
			break
		}
	}

	if compact == nil || int(primary) >= len(validators) {
		return nil
	}

	req := fromPayload(prepareRequestType, p.(*Payload), m.PrepareRequest.msgPayload)
	req.SetValidatorIndex(primary)
	req.Sender = validators[primary].(*PublicKey).Account
	req.Witness = compact.InvocationScript

	return req
}

// GetPrepareResponses implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) GetPrepareResponses(p dbft.ConsensusPayload[common.Hash, *types.Transaction], validators []dbft.PublicKey) []dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	if m.PreparationHashExt == nil {
		return nil
	}

	ps := make([]dbft.ConsensusPayload[common.Hash, *types.Transaction], 0, len(m.PreparationPayloads))

	for _, resp := range m.PreparationPayloads {
		if resp == nil || int(resp.ValidatorIndex) >= len(validators) {
			continue
		}
		r := fromPayload(prepareResponseType, p.(*Payload), &prepareResponse{
			PreparationHashExt: *m.PreparationHashExt,
		})
		r.SetValidatorIndex(uint16(resp.ValidatorIndex))
		r.Sender = validators[resp.ValidatorIndex].(*PublicKey).Account
		r.Witness = resp.InvocationScript

		ps = append(ps, r)
	}

	return ps
}

// GetChangeViews implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) GetChangeViews(p dbft.ConsensusPayload[common.Hash, *types.Transaction], validators []dbft.PublicKey) []dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	ps := make([]dbft.ConsensusPayload[common.Hash, *types.Transaction], 0, len(m.ChangeViewPayloads))

	for _, cv := range m.ChangeViewPayloads {
		if cv == nil || int(cv.ValidatorIndex) >= len(validators) || cv.OriginalViewNumber == math.MaxUint8 {
			continue
		}
		c := fromPayload(changeViewType, p.(*Payload), &changeView{
			newViewNumber: cv.OriginalViewNumber + 1,
			TimestampExt:  cv.Timestamp,
		})
		c.message.ViewNumber = cv.OriginalViewNumber
		c.SetValidatorIndex(uint16(cv.ValidatorIndex))
		c.Sender = validators[cv.ValidatorIndex].(*PublicKey).Account
		c.Witness = cv.InvocationScript

		ps = append(ps, c)
	}

	return ps
}

// GetPreCommits implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) GetPreCommits(p dbft.ConsensusPayload[common.Hash, *types.Transaction], validators []dbft.PublicKey) []dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	ps := make([]dbft.ConsensusPayload[common.Hash, *types.Transaction], 0, len(m.PreCommitPayloads))

	for _, c := range m.PreCommitPayloads {
		if c == nil || int(c.ValidatorIndex) >= len(validators) {
			continue
		}
		cc := fromPayload(preCommitType, p.(*Payload), &preCommit{dataExt: c.Data})
		cc.message.ViewNumber = c.ViewNumber
		cc.SetValidatorIndex(uint16(c.ValidatorIndex))
		cc.Sender = validators[c.ValidatorIndex].(*PublicKey).Account
		cc.Witness = c.InvocationScript

		ps = append(ps, cc)
	}

	return ps
}

// GetCommits implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) GetCommits(p dbft.ConsensusPayload[common.Hash, *types.Transaction], validators []dbft.PublicKey) []dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	ps := make([]dbft.ConsensusPayload[common.Hash, *types.Transaction], 0, len(m.CommitPayloads))

	for _, c := range m.CommitPayloads {
		if c == nil || int(c.ValidatorIndex) >= len(validators) {
			continue
		}
		cc := fromPayload(commitType, p.(*Payload), &commit{version: m.version, signature: c.Signature})
		cc.message.ViewNumber = c.ViewNumber
		cc.SetValidatorIndex(uint16(c.ValidatorIndex))
		cc.Sender = validators[c.ValidatorIndex].(*PublicKey).Account
		cc.Witness = c.InvocationScript
		cc.getBlockExtraVersion = func(_ *big.Int) dbftutil.ExtraVersion { return m.version }
		ps = append(ps, cc)
	}

	return ps
}

// PreparationHash implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) PreparationHash() *common.Hash {
	return m.PreparationHashExt
}

// SetPreparationHash implements the payload.RecoveryMessage interface.
func (m *recoveryMessage) SetPreparationHash(h *common.Hash) {
	m.PreparationHashExt = h
}

func fromPayload(t messageType, recovery *Payload, p any) *Payload {
	return &Payload{
		Message: dbftproto.Message{
			ValidBlockEnd: recovery.BlockIndex,
			Sender:        recovery.Sender,
		},
		message: message{
			Type:       t,
			BlockIndex: recovery.BlockIndex,
			ViewNumber: recovery.message.ViewNumber,
			msgPayload: p,
		},
	}
}

// EncodeRLP serializes recoveryMessage as RLP.
func (m *recoveryMessage) EncodeRLP(w io.Writer) error {
	return rlp.Encode(w, &recoveryMessageAux{
		PreparationPayloads: m.PreparationPayloads,
		CommitPayloads:      m.CommitPayloads,
		PreCommitPayloads:   m.PreCommitPayloads,
		ChangeViewPayloads:  m.ChangeViewPayloads,
		PreparationHashExt:  m.PreparationHashExt,
		PrepareRequest:      m.PrepareRequest,
	})
}

// DecodeRLP decodes recoveryMessage from RLP.
func (m *recoveryMessage) DecodeRLP(s *rlp.Stream) error {
	var aux = recoveryMessageAux{
		PrepareRequest: &message{},
	}
	if err := s.Decode(&aux); err != nil {
		return err
	}

	// Perform validity and DoS bounds checks.
	if len(aux.PreparationPayloads) > maxRecoveryPayloads ||
		len(aux.PreCommitPayloads) > maxRecoveryPayloads ||
		len(aux.CommitPayloads) > maxRecoveryPayloads ||
		len(aux.ChangeViewPayloads) > maxRecoveryPayloads {
		return errors.New("recovery message exceeds maximum payload count")
	}
	if aux.PrepareRequest != nil && aux.PrepareRequest.Type != prepareRequestType {
		return errors.New("recovery message PrepareRequest has wrong type")
	}
	for i, p := range aux.PreparationPayloads {
		if p == nil {
			return fmt.Errorf("recovery message PreparationPayloads[%d] is nil", i)
		}
	}
	for i, c := range aux.CommitPayloads {
		if c == nil {
			return fmt.Errorf("recovery message CommitPayloads[%d] is nil", i)
		}
	}
	for i, cv := range aux.ChangeViewPayloads {
		if cv == nil {
			return fmt.Errorf("recovery message ChangeViewPayloads[%d] is nil", i)
		}
	}
	for i, pc := range aux.PreCommitPayloads {
		if pc == nil {
			return fmt.Errorf("recovery message PreCommitPayloads[%d] is nil", i)
		}
		tmp := &preCommit{dataExt: pc.Data}
		if err := tmp.decodeCached(); err != nil {
			return fmt.Errorf("recovery message PreCommitPayloads[%d] has invalid data: %w", i, err)
		}
	}

	m.PreparationPayloads = aux.PreparationPayloads
	m.PreCommitPayloads = aux.PreCommitPayloads
	m.CommitPayloads = aux.CommitPayloads
	m.ChangeViewPayloads = aux.ChangeViewPayloads
	m.PreparationHashExt = aux.PreparationHashExt
	m.PrepareRequest = aux.PrepareRequest
	return nil
}
