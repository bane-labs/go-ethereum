package antimev

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
)

var (
	// EnvelopeV2Prefix is the 4-byte selector for V2 post-quantum ML-KEM-768
	// MPCitH-VE Envelope transactions (76 bytes on-chain calldata; proof and
	// ciphertext are transmitted out-of-band in PQSidecar).
	EnvelopeV2Prefix = []byte{0xff, 0xff, 0xff, 0xfe}

	// EnvelopeV2SidecarHashLen is the length of the SHA3-256 PQSidecar hash.
	EnvelopeV2SidecarHashLen = common.HashLength

	// EnvelopeV2DataLen is the exact calldata length of a V2 Envelope transaction:
	// 0xfffffffe (4B) | epoch (4B) | gasLimit (4B) | innerTxHash (32B) | sidecarHash (32B) = 76B.
	EnvelopeV2DataLen = EncryptedDataPrefixLen + EncryptedDataRoundLen + EncryptedDataGasLen + EncryptedDataHashLen + EnvelopeV2SidecarHashLen
)

// EnvelopeV2Header is the structured representation of a V2 post-quantum Envelope's
// 76-byte on-chain calldata payload.
type EnvelopeV2Header struct {
	Epoch       uint32
	GasLimit    uint32
	InnerTxHash common.Hash
	SidecarHash common.Hash
}

// Encode serializes h to its canonical 76-byte calldata form for GovReward.fallback().
func (h EnvelopeV2Header) Encode() []byte {
	out := make([]byte, EnvelopeV2DataLen)
	copy(out[0:4], EnvelopeV2Prefix)
	binary.BigEndian.PutUint32(out[4:8], h.Epoch)
	binary.BigEndian.PutUint32(out[8:12], h.GasLimit)
	copy(out[12:44], h.InnerTxHash.Bytes())
	copy(out[44:76], h.SidecarHash.Bytes())
	return out
}

// Context builds the 68-byte EnvelopeContext bound into MPCitH-VE Fiat-Shamir
// challenges and AES-256-GCM AAD for this V2 Envelope transaction.
func (h EnvelopeV2Header) Context(sender common.Address, nonce uint64) pqtpke.EnvelopeContext {
	return BuildPQEnvelopeContext(h.Epoch, h.GasLimit, h.InnerTxHash, sender, nonce)
}

// IsEnvelopeV2Data reports whether data matches the 76-byte V2 PQ Envelope format.
func IsEnvelopeV2Data(data []byte) bool {
	return len(data) == EnvelopeV2DataLen && bytes.HasPrefix(data, EnvelopeV2Prefix)
}

// IsEnvelopeV2 reports whether tx is a V2 post-quantum Envelope transaction.
func IsEnvelopeV2(tx *types.Transaction) bool {
	return EnvelopeVersionOf(tx) == EnvelopeVersionV2
}

// DecodeEnvelopeV2Header parses a 76-byte V2 Envelope calldata slice into an EnvelopeV2Header.
func DecodeEnvelopeV2Header(data []byte) (EnvelopeV2Header, error) {
	if !IsEnvelopeV2Data(data) {
		return EnvelopeV2Header{}, fmt.Errorf("%w: invalid V2 envelope calldata length %d", ErrInvalidPQEnvelope, len(data))
	}
	return EnvelopeV2Header{
		Epoch:       binary.BigEndian.Uint32(data[4:8]),
		GasLimit:    binary.BigEndian.Uint32(data[8:12]),
		InnerTxHash: common.BytesToHash(data[12:44]),
		SidecarHash: common.BytesToHash(data[44:76]),
	}, nil
}

// DecodeEnvelopeV2 validates tx as a V2 Envelope and parses its 76-byte header.
func DecodeEnvelopeV2(tx *types.Transaction) (EnvelopeV2Header, error) {
	if !IsEnvelopeV2(tx) {
		return EnvelopeV2Header{}, ErrInvalidPQEnvelope
	}
	return DecodeEnvelopeV2Header(tx.Data())
}
