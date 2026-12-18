package dbft

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/crypto/tpke"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/nspcc-dev/dbft"
)

// maxDecryptionShares is the maximum number of shares that preCommit message allowed
// to carry. This number is actually restricted by the maximum number of Envelope
// transactions per block, but this value depends on floating fees, thus
// maxDecryptionSharesPerBlock is intentionally higher than max Envelopes per block
// and may be accepted only at preCommit decoding level.
const maxDecryptionSharesPerBlock = 1000

// pqPreCommitMagic is the 4-byte version header identifying V2 post-quantum
// decryption share payloads in PreCommit messages. Because its little-endian uint32
// interpretation (0x32565150 = 844,517,712) exceeds maxDecryptionSharesPerBlock (1000),
// it can never collide with legacy V1 BLS share payloads.
var pqPreCommitMagic = []byte{'P', 'Q', 'V', '2'}

// preCommitSharesV1 holds decoded legacy V1 BLS12-381 decryption shares.
type preCommitSharesV1 struct {
	curr []*tpke.DecryptionShare
	prev []*tpke.DecryptionShare
}

// preCommitSharesV2 holds decoded V2 post-quantum 896-byte decryption share payloads.
type preCommitSharesV2 struct {
	curr [][pqtpke.VerifiableDecryptionShareBytes]byte
	prev [][pqtpke.VerifiableDecryptionShareBytes]byte
}

// preCommit represents dBFT PreCommit message.
type preCommit struct {
	// dataExt is a serialized set of shares ordered by the same way as Envelope
	// transactions in the proposed block. This field is always not empty because
	// of the way how preCommits are created/received by node.
	dataExt []byte

	// cached indicates whether shares content has been decoded from dataExt into
	// either sharesV1 (legacy BLS) or sharesV2 (post-quantum).
	cached   bool
	sharesV1 *preCommitSharesV1
	sharesV2 *preCommitSharesV2
}

// preCommitAux is an auxiliary structure used for preCommit RLP encoding.
type preCommitAux struct {
	DataExt []byte
}

var _ dbft.PreCommit = (*preCommit)(nil)

// Data implements the payload.PreCommit interface.
func (p *preCommit) Data() []byte {
	return p.dataExt
}

// Version returns the Envelope version carried by this preCommit payload.
func (m *preCommit) Version() antimev.EnvelopeVersion {
	if hasPQSharesPrefix(m.dataExt) {
		return antimev.EnvelopeVersionV2
	}
	return antimev.EnvelopeVersionV1
}

// EncodeRLP serializes preCommit as RLP.
func (m *preCommit) EncodeRLP(w io.Writer) error {
	return rlp.Encode(w, &preCommitAux{
		DataExt: m.dataExt,
	})
}

// DecodeRLP decodes preCommit from RLP.
func (m *preCommit) DecodeRLP(s *rlp.Stream) error {
	var (
		aux preCommitAux
		err error
	)
	if err = s.Decode(&aux); err != nil {
		return err
	}

	m.dataExt = aux.DataExt
	if err = m.decodeCached(); err != nil {
		return err
	}
	return nil
}

func (m *preCommit) decodeCached() error {
	if hasPQSharesPrefix(m.dataExt) {
		curr, prev, err := decodeSharesV2(m.dataExt)
		if err != nil {
			return fmt.Errorf("failed to decode V2 PQ shares: %w", err)
		}
		m.sharesV1 = nil
		m.sharesV2 = &preCommitSharesV2{curr: curr, prev: prev}
	} else {
		curr, prev, err := decodeSharesV1(m.dataExt)
		if err != nil {
			return fmt.Errorf("failed to decode V1 shares: %w", err)
		}
		m.sharesV1 = &preCommitSharesV1{curr: curr, prev: prev}
		m.sharesV2 = nil
	}
	m.cached = true
	return nil
}

func (m *preCommit) ensureDecoded() {
	if !m.cached {
		if err := m.decodeCached(); err != nil {
			panic(fmt.Errorf("bug: invalid locally constructed shares: %w", err))
		}
	}
}

// SharesV1 returns the legacy V1 BLS tpke.DecryptionShare slices carried by preCommit.
func (m *preCommit) SharesV1() ([]*tpke.DecryptionShare, []*tpke.DecryptionShare) {
	m.ensureDecoded()
	if m.sharesV1 == nil {
		return nil, nil
	}
	return m.sharesV1.curr, m.sharesV1.prev
}

// SharesV2 returns the V2 post-quantum 896-byte decryption share payloads carried by preCommit.
func (m *preCommit) SharesV2() ([][pqtpke.VerifiableDecryptionShareBytes]byte, [][pqtpke.VerifiableDecryptionShareBytes]byte) {
	m.ensureDecoded()
	if m.sharesV2 == nil {
		return nil, nil
	}
	return m.sharesV2.curr, m.sharesV2.prev
}

func hasPQSharesPrefix(data []byte) bool {
	return len(data) >= len(pqPreCommitMagic) && bytes.Equal(data[:len(pqPreCommitMagic)], pqPreCommitMagic)
}

// encodeSharesV2 encodes fixed 896-byte V2 PQ decryption shares with the "PQV2" header:
// "PQV2" (4B) | nCurr (4B LE) | nPrev (4B LE) | sharesCurr (nCurr * 896B) | sharesPrev (nPrev * 896B).
func encodeSharesV2(sharesCurr, sharesPrev [][pqtpke.VerifiableDecryptionShareBytes]byte) []byte {
	const headerLen = 4 + 4 + 4
	total := len(sharesCurr) + len(sharesPrev)
	res := make([]byte, headerLen, headerLen+pqtpke.VerifiableDecryptionShareBytes*total)
	copy(res[0:4], pqPreCommitMagic)
	binary.LittleEndian.PutUint32(res[4:8], uint32(len(sharesCurr)))
	binary.LittleEndian.PutUint32(res[8:12], uint32(len(sharesPrev)))
	for i := range sharesCurr {
		res = append(res, sharesCurr[i][:]...)
	}
	for i := range sharesPrev {
		res = append(res, sharesPrev[i][:]...)
	}
	return res
}

// decodeSharesV2 decodes V2 post-quantum decryption share payloads from a PreCommit DataExt slice.
func decodeSharesV2(data []byte) ([][pqtpke.VerifiableDecryptionShareBytes]byte, [][pqtpke.VerifiableDecryptionShareBytes]byte, error) {
	const headerLen = 12
	if len(data) < headerLen || !hasPQSharesPrefix(data) {
		return nil, nil, fmt.Errorf("invalid V2 PQ shares header: len %d", len(data))
	}
	nCurr := binary.LittleEndian.Uint32(data[4:8])
	nPrev := binary.LittleEndian.Uint32(data[8:12])
	n := uint64(nCurr) + uint64(nPrev)
	if n > maxDecryptionSharesPerBlock {
		return nil, nil, fmt.Errorf("too many V2 PQ shares: got %d/%d, allowed %d at max", nCurr, nPrev, maxDecryptionSharesPerBlock)
	}
	expectedLen := headerLen + int(n)*pqtpke.VerifiableDecryptionShareBytes
	if len(data) != expectedLen {
		return nil, nil, fmt.Errorf("V2 PQ shares slice has invalid length: expected %d, got %d", expectedLen, len(data))
	}

	curr := make([][pqtpke.VerifiableDecryptionShareBytes]byte, nCurr)
	prev := make([][pqtpke.VerifiableDecryptionShareBytes]byte, nPrev)
	off := headerLen
	for i := range curr {
		copy(curr[i][:], data[off:off+pqtpke.VerifiableDecryptionShareBytes])
		off += pqtpke.VerifiableDecryptionShareBytes
	}
	for i := range prev {
		copy(prev[i][:], data[off:off+pqtpke.VerifiableDecryptionShareBytes])
		off += pqtpke.VerifiableDecryptionShareBytes
	}
	return curr, prev, nil
}

// encodeSharesV1 encodes legacy V1 tpke.DecryptionShare slices for preCommit serialization.
func encodeSharesV1(sharesCurr []*tpke.DecryptionShare, sharesPrev []*tpke.DecryptionShare) []byte {
	var res = make([]byte, 4*2, 4*2+tpke.DecryptionShareSize*(len(sharesCurr)+len(sharesPrev)))
	binary.LittleEndian.PutUint32(res, uint32(len(sharesCurr)))
	binary.LittleEndian.PutUint32(res[4:], uint32(len(sharesPrev)))
	for i := range sharesCurr {
		res = append(res, sharesCurr[i].ToBytes()...)
	}
	for i := range sharesPrev {
		res = append(res, sharesPrev[i].ToBytes()...)
	}
	return res
}

// decodeSharesV1 decodes legacy V1 tpke.DecryptionShare slices from a preCommit DataExt slice.
func decodeSharesV1(data []byte) ([]*tpke.DecryptionShare, []*tpke.DecryptionShare, error) {
	offset := 8
	if len(data) < offset {
		return nil, nil, fmt.Errorf("shares slice is too short: expected at least %d bytes, got %d", offset, len(data))
	}

	nCurr := binary.LittleEndian.Uint32(data[:4])
	nPrev := binary.LittleEndian.Uint32(data[4:offset])
	n := uint64(nCurr) + uint64(nPrev)
	if n > maxDecryptionSharesPerBlock {
		return nil, nil, fmt.Errorf("too many shares: got %d/%d, allowed %d at max", nCurr, nPrev, maxDecryptionSharesPerBlock)
	}
	expectedLen := offset + int(n)*tpke.DecryptionShareSize
	if len(data) != expectedLen {
		return nil, nil, fmt.Errorf("shares slise has invalid length: expected %d, got %d", expectedLen, len(data))
	}

	var (
		curr = make([]*tpke.DecryptionShare, nCurr)
		prev = make([]*tpke.DecryptionShare, nPrev)
	)
	for i := range curr {
		curr[i] = &tpke.DecryptionShare{}
		_, err := curr[i].FromBytes(data[offset : offset+tpke.DecryptionShareSize])
		if err != nil {
			return nil, nil, fmt.Errorf("decoding current round share %d: %w", i, err)
		}
		offset += tpke.DecryptionShareSize
	}
	for i := range prev {
		prev[i] = &tpke.DecryptionShare{}
		_, err := prev[i].FromBytes(data[offset : offset+tpke.DecryptionShareSize])
		if err != nil {
			return nil, nil, fmt.Errorf("decoding previous round share %d: %w", i, err)
		}
		offset += tpke.DecryptionShareSize
	}

	return curr, prev, nil
}
