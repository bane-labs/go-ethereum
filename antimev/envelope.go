package antimev

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/tpke"
	"github.com/ethereum/go-ethereum/params"
)

// EnvelopeVersion identifies the wire format version of an Anti-MEV Envelope transaction.
type EnvelopeVersion uint8

const (
	EnvelopeVersionUnknown EnvelopeVersion = 0
	// EnvelopeVersionV1 is the legacy BLS12-381 inline-ciphertext Envelope format (prefix 0xffffffff).
	EnvelopeVersionV1 EnvelopeVersion = 1
	// EnvelopeVersionV2 is the post-quantum ML-KEM-768 MPCitH-VE inline-ciphertext Envelope format
	// (prefix 0xfffffffe) backed by an off-chain proof-only PQSidecar.
	EnvelopeVersionV2 EnvelopeVersion = 2
)

// MinEncryptedGasLimit is the minimum required gas limit for encrypted transaction.
// It is set to be equal to a simple transfer execution cost since it is assumed that
// minimum valid encrypted transaction structure is a simple transfer.
const MinEncryptedGasLimit = uint32(params.TxGas)

var (
	// EncryptedDataPrefix is the V1 prefix of legacy BLS Envelope transaction's data. It's used to
	// distinguish simple transactions that have GovernanceRewardProxy contract as a
	// receiver from Envelope transactions carrying encrypted information inside.
	EncryptedDataPrefix = []byte{0xff, 0xff, 0xff, 0xff}

	// EncryptedDataPrefixLen is the length of the 4-byte Envelope version prefix.
	EncryptedDataPrefixLen = len(EncryptedDataPrefix)

	// EncryptedDataRoundLen is the amount of bytes that encoded DKG round / PQ epoch of transaction
	// encryption takes in the Envelope's data byte slice (the size of Uint32).
	EncryptedDataRoundLen = 4

	// EncryptedDataGasLen is the amount of bytes that encoded gas space to reserve for
	// the decrypted transaction in the block (the size of Uint32).
	EncryptedDataGasLen = 4

	// EncryptedDataHashLen is the amount of bytes that represents the hash of an
	// encrypted transaction.
	EncryptedDataHashLen = common.HashLength

	// minEncryptedDataSize is the minimum size of V1 encrypted data stored in the
	// Envelope transaction. It consists of the constant-length prefix,
	// constant-length CipherText and variable-length encrypted message. The size of
	// a simple gas transfer with 1 gwei (105 bytes) is taken as a reference point
	// for evaluation of variable-length part; it is padded to be even to the AES
	// block size as required by AES encryption rules.
	minEncryptedDataSize = EncryptedDataPrefixLen + EncryptedDataRoundLen + EncryptedDataGasLen + EncryptedDataHashLen + tpke.CipherTextSize + 105 + (aes.BlockSize - 105%aes.BlockSize)
)

// EnvelopeDataVersion returns the Envelope version matching data, or EnvelopeVersionUnknown.
func EnvelopeDataVersion(data []byte) EnvelopeVersion {
	switch {
	case IsEnvelopeV1Data(data):
		return EnvelopeVersionV1
	case IsEnvelopeV2Data(data):
		return EnvelopeVersionV2
	default:
		return EnvelopeVersionUnknown
	}
}

// EnvelopeVersionOf returns the Envelope version of tx, or EnvelopeVersionUnknown if tx is not an Envelope.
func EnvelopeVersionOf(tx *types.Transaction) EnvelopeVersion {
	if tx == nil || tx.Type() == types.BlobTxType || tx.Type() == types.SetCodeTxType || !IsEnvelopeToAddress(tx.To()) {
		return EnvelopeVersionUnknown
	}
	return EnvelopeDataVersion(tx.Data())
}

// IsEnvelope checks whether a transaction is an Envelope transaction (V1 or V2).
// The criteria include receiver's address, data prefix and data length check.
func IsEnvelope(tx *types.Transaction) bool {
	return EnvelopeVersionOf(tx) != EnvelopeVersionUnknown
}

// IsEnvelopeV1 checks whether a transaction is a legacy V1 BLS Envelope transaction.
func IsEnvelopeV1(tx *types.Transaction) bool {
	return EnvelopeVersionOf(tx) == EnvelopeVersionV1
}

// IsEnvelopeForHeight reports whether tx is an active Envelope format at blockNum:
// V2 from NeoXPQAMEV onward, V1 before NeoXPQAMEV.
func IsEnvelopeForHeight(cfg *params.ChainConfig, blockNum *big.Int, tx *types.Transaction) bool {
	if cfg != nil && cfg.IsNeoXPQAMEV(blockNum) {
		return IsEnvelopeV2(tx)
	}
	return IsEnvelopeV1(tx)
}

// IsEnvelopeDataForHeight reports whether data matches the active Envelope format at blockNum:
// V2 from NeoXPQAMEV onward, V1 before NeoXPQAMEV.
func IsEnvelopeDataForHeight(cfg *params.ChainConfig, blockNum *big.Int, data []byte) bool {
	if cfg != nil && cfg.IsNeoXPQAMEV(blockNum) {
		return IsEnvelopeV2Data(data)
	}
	return IsEnvelopeV1Data(data)
}

// IsEnvelopeToAddress checks whether an address pointer has the expected value for
// Envelope To address.
func IsEnvelopeToAddress(addr *common.Address) bool {
	if addr == nil || *addr != systemcontracts.GovernanceRewardProxyHash {
		return false
	}
	return true
}

// IsEnvelopeV1Data checks whether the input data bytes match the V1 BLS Envelope format.
func IsEnvelopeV1Data(data []byte) bool {
	return len(data) >= minEncryptedDataSize && bytes.HasPrefix(data, EncryptedDataPrefix)
}

// IsEnvelopeData checks whether the input data bytes match a supported Envelope format (V1 or V2).
func IsEnvelopeData(data []byte) bool {
	return EnvelopeDataVersion(data) != EnvelopeVersionUnknown
}

// GetEncryptedHash returns the hash of inner encrypted transaction specified in an
// unencrypted part of Envelope data (shared layout across V1 and V2).
func GetEncryptedHash(envelope *types.Transaction) common.Hash {
	hashOffset := EncryptedDataPrefixLen + EncryptedDataRoundLen + EncryptedDataGasLen
	return common.Hash(envelope.Data()[hashOffset : hashOffset+EncryptedDataHashLen])
}

// GetEncryptedGas returns the gas limit of inner encrypted transaction specified in an
// unencrypted part of Envelope data (shared layout across V1 and V2).
func GetEncryptedGas(envelopeData []byte) uint32 {
	gasOffset := EncryptedDataPrefixLen + EncryptedDataRoundLen
	return binary.BigEndian.Uint32(envelopeData[gasOffset : gasOffset+EncryptedDataGasLen])
}

// EnvelopeInfo is a wrapped packet of an Envelope and its handling result.
type EnvelopeInfo struct {
	Envelope  *types.Transaction `json:"envelope"`  // Original Envelope transaction
	Decrypted *types.Transaction `json:"decrypted"` // Decrypted inner transaction
	Err       *string            `json:"err"`       // Decryption error, if any
}
