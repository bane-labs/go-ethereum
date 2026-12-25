package antimev

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
)

const (
	// EnvelopeV2NonceLen is the AES-256-GCM nonce length embedded inline in V2 Envelope calldata.
	EnvelopeV2NonceLen = 12

	// EnvelopeV2GCMTagLen is the AES-256-GCM authentication tag length.
	EnvelopeV2GCMTagLen = 16
)

var (
	// EnvelopeV2Prefix is the 4-byte selector for V2 post-quantum ML-KEM-768
	// MPCitH-VE Envelope transactions (76-byte header + inline 12-byte AES-256-GCM
	// nonce + ciphertext on-chain; MPCitH-VE proof is transmitted out-of-band in PQSidecar).
	EnvelopeV2Prefix = []byte{0xff, 0xff, 0xff, 0xfe}

	// EnvelopeV2SidecarHashLen is the length of the SHA3-256 PQSidecar hash.
	EnvelopeV2SidecarHashLen = common.HashLength

	// EnvelopeV2HeaderLen is the fixed prefix length of a V2 Envelope calldata payload:
	// 0xfffffffe (4B) | epoch (4B) | gasLimit (4B) | innerTxHash (32B) | sidecarHash (32B) = 76B.
	EnvelopeV2HeaderLen = EncryptedDataPrefixLen + EncryptedDataRoundLen + EncryptedDataGasLen + EncryptedDataHashLen + EnvelopeV2SidecarHashLen

	// EnvelopeV2MinDataLen is the minimum valid calldata length of a V2 Envelope transaction:
	// 76B header | 12B AES-256-GCM nonce | >= 16B AES-256-GCM ciphertext (tag minimum).
	EnvelopeV2MinDataLen = EnvelopeV2HeaderLen + EnvelopeV2NonceLen + EnvelopeV2GCMTagLen
)

// EnvelopeV2Header is the structured representation of a V2 post-quantum Envelope's
// on-chain calldata payload (fixed 76B header + inline AES-256-GCM nonce and ciphertext).
type EnvelopeV2Header struct {
	Epoch       uint32
	GasLimit    uint32
	InnerTxHash common.Hash
	SidecarHash common.Hash
	Nonce       [EnvelopeV2NonceLen]byte
	Ciphertext  []byte
}

// Encode serializes h to its canonical calldata form for GovReward.fallback().
func (h EnvelopeV2Header) Encode() []byte {
	out := make([]byte, EnvelopeV2HeaderLen+EnvelopeV2NonceLen+len(h.Ciphertext))
	copy(out[0:4], EnvelopeV2Prefix)
	binary.BigEndian.PutUint32(out[4:8], h.Epoch)
	binary.BigEndian.PutUint32(out[8:12], h.GasLimit)
	copy(out[12:44], h.InnerTxHash.Bytes())
	copy(out[44:76], h.SidecarHash.Bytes())
	copy(out[76:88], h.Nonce[:])
	copy(out[88:], h.Ciphertext)
	return out
}

// CiphertextHash returns the canonical 32-byte SHA3-256 digest binding this
// transaction's inline (Nonce, Ciphertext) to its off-chain PQSidecar proof.
func (h EnvelopeV2Header) CiphertextHash() [32]byte {
	return pqtpke.ComputeCiphertextHash(h.Nonce, h.Ciphertext)
}

// Context builds the 68-byte EnvelopeContext bound into MPCitH-VE Fiat-Shamir
// challenges and AES-256-GCM AAD for this V2 Envelope transaction.
func (h EnvelopeV2Header) Context(sender common.Address, nonce uint64) pqtpke.EnvelopeContext {
	return BuildPQEnvelopeContext(h.Epoch, h.GasLimit, h.InnerTxHash, sender, nonce)
}

// IsEnvelopeV2Data reports whether data matches the V2 PQ Envelope format.
func IsEnvelopeV2Data(data []byte) bool {
	return len(data) >= EnvelopeV2MinDataLen && bytes.HasPrefix(data, EnvelopeV2Prefix)
}

// IsEnvelopeV2 reports whether tx is a V2 post-quantum Envelope transaction.
func IsEnvelopeV2(tx *types.Transaction) bool {
	return EnvelopeVersionOf(tx) == EnvelopeVersionV2
}

// DecodeEnvelopeV2Header parses a V2 Envelope calldata slice into an EnvelopeV2Header.
func DecodeEnvelopeV2Header(data []byte) (EnvelopeV2Header, error) {
	if !IsEnvelopeV2Data(data) {
		return EnvelopeV2Header{}, fmt.Errorf("%w: invalid V2 envelope calldata length %d", ErrInvalidPQEnvelope, len(data))
	}
	var nonce [EnvelopeV2NonceLen]byte
	copy(nonce[:], data[76:88])
	ct := make([]byte, len(data)-88)
	copy(ct, data[88:])
	return EnvelopeV2Header{
		Epoch:       binary.BigEndian.Uint32(data[4:8]),
		GasLimit:    binary.BigEndian.Uint32(data[8:12]),
		InnerTxHash: common.BytesToHash(data[12:44]),
		SidecarHash: common.BytesToHash(data[44:76]),
		Nonce:       nonce,
		Ciphertext:  ct,
	}, nil
}

// DecodeEnvelopeV2 validates tx as a V2 Envelope and parses its header and inline ciphertext.
func DecodeEnvelopeV2(tx *types.Transaction) (EnvelopeV2Header, error) {
	if !IsEnvelopeV2(tx) {
		return EnvelopeV2Header{}, ErrInvalidPQEnvelope
	}
	return DecodeEnvelopeV2Header(tx.Data())
}
