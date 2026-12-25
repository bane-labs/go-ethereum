package antimev

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
)

var (
	ErrInvalidPQEnvelope = errors.New("invalid PQ envelope")
	ErrPQSidecarTooLarge = errors.New("PQ sidecar exceeds maximum size")
)

// BuildPQEnvelopeContext constructs the 68-byte domain context bound into both
// MPCitH-VE Fiat-Shamir challenges and AES-256-GCM AAD.
func BuildPQEnvelopeContext(epoch, gasLimit uint32, innerTxHash common.Hash, sender common.Address, nonce uint64) pqtpke.EnvelopeContext {
	var ctx pqtpke.EnvelopeContext
	ctx.Epoch = epoch
	ctx.GasLimit = gasLimit
	copy(ctx.InnerTxHash[:], innerTxHash.Bytes())
	copy(ctx.Sender[:], sender.Bytes())
	ctx.TxNonce = nonce
	return ctx
}

// BuildPQEnvelopeContextFromTx extracts the 68-byte EnvelopeContext from an on-chain
// V2 PQ Envelope transaction and its recovered sender address.
func BuildPQEnvelopeContextFromTx(tx *types.Transaction, sender common.Address) (pqtpke.EnvelopeContext, error) {
	hdr, err := DecodeEnvelopeV2(tx)
	if err != nil {
		return pqtpke.EnvelopeContext{}, err
	}
	return hdr.Context(sender, tx.Nonce()), nil
}

// PQEncryptTx encrypts a raw RLP-encoded inner transaction under the PQ committee's
// ML-KEM-768 public keys, returning:
//   - env: parsed proof-only VerifiableEnvelope
//   - rawSidecar: canonical binary proof bytes to upload via eth_uploadPQEnvelope
//   - envelopeHash: SHA3-256(rawSidecar) embedded into the on-chain tx header
//   - txData: V2 calldata (76B header + 12B AES-256-GCM nonce + ciphertext) for GovReward.fallback()
//   - ctx: 68-byte EnvelopeContext bound into Fiat-Shamir and AES-GCM AAD
func PQEncryptTx(
	committee *pqtpke.CommitteePublicKey,
	epoch, gasLimit uint32,
	sender common.Address,
	nonce uint64,
	rawInnerTx []byte,
) (*pqtpke.VerifiableEnvelope, []byte, common.Hash, []byte, pqtpke.EnvelopeContext, error) {
	if committee == nil {
		return nil, nil, common.Hash{}, nil, pqtpke.EnvelopeContext{}, ErrNoPubKey
	}
	innerTxHash := crypto.Keccak256Hash(rawInnerTx)
	ctx := BuildPQEnvelopeContext(epoch, gasLimit, innerTxHash, sender, nonce)
	env, gcmNonce, ciphertext, err := pqtpke.EncryptVerifiable(committee, ctx, rawInnerTx)
	if err != nil {
		return nil, nil, common.Hash{}, nil, pqtpke.EnvelopeContext{}, err
	}
	rawSidecar, err := env.MarshalBinary()
	if err != nil {
		return nil, nil, common.Hash{}, nil, pqtpke.EnvelopeContext{}, err
	}
	hashBytes, err := env.EnvelopeHash()
	if err != nil {
		return nil, nil, common.Hash{}, nil, pqtpke.EnvelopeContext{}, err
	}
	envelopeHash := common.Hash(hashBytes)
	hdr := EnvelopeV2Header{
		Epoch:       epoch,
		GasLimit:    gasLimit,
		InnerTxHash: innerTxHash,
		SidecarHash: envelopeHash,
		Nonce:       gcmNonce,
		Ciphertext:  ciphertext,
	}
	txData := hdr.Encode()
	return env, rawSidecar, envelopeHash, txData, ctx, nil
}

// PQVerifySidecar unmarshals and verifies a canonical PQSidecar against the given
// committee public key and EnvelopeContext, returning the parsed envelope, its
// VerifiedEnvelopeCache (for fast ~0.2ms decryption aggregation), and SHA3-256 hash.
func PQVerifySidecar(
	committee *pqtpke.CommitteePublicKey,
	rawSidecar []byte,
	ctx pqtpke.EnvelopeContext,
) (*pqtpke.VerifiableEnvelope, *pqtpke.VerifiedEnvelopeCache, common.Hash, error) {
	if committee == nil {
		return nil, nil, common.Hash{}, ErrNoPubKey
	}
	maxSize := pqtpke.MaxVerifiableEnvelopeBytes(committee.Threshold, committee.Total)
	if maxSize == 0 || maxSize > MaxPQSidecarSize {
		maxSize = MaxPQSidecarSize
	}
	if len(rawSidecar) == 0 || len(rawSidecar) > maxSize {
		return nil, nil, common.Hash{}, fmt.Errorf("%w: %d bytes (max %d)", ErrPQSidecarTooLarge, len(rawSidecar), maxSize)
	}
	env, err := pqtpke.UnmarshalVerifiableEnvelope(rawSidecar, committee.Threshold, committee.Total)
	if err != nil {
		return nil, nil, common.Hash{}, fmt.Errorf("%w: %v", ErrInvalidPQEnvelope, err)
	}
	cache, err := pqtpke.VerifyEnvelopeProof(committee, ctx, env)
	if err != nil {
		return nil, nil, common.Hash{}, fmt.Errorf("%w: %v", ErrInvalidPQEnvelope, err)
	}
	return env, cache, common.Hash(cache.EnvelopeHash), nil
}

// PQCommitteeFromBundle reconstructs a validated CommitteePublicKey from the packed
// n * 1,184-byte ML-KEM-768 bundle stored in KeyManagement.aggregatedCommitments[round].
func PQCommitteeFromBundle(kemBundle []byte) (*pqtpke.CommitteePublicKey, error) {
	if len(kemBundle) == 0 || len(kemBundle)%pqtpke.KEMPublicKeySize != 0 {
		return nil, fmt.Errorf("%w: KEM bundle length %d", ErrLengthMismatch, len(kemBundle))
	}
	n := len(kemBundle) / pqtpke.KEMPublicKeySize
	t, err := pqtpke.ThresholdForSize(n)
	if err != nil {
		return nil, err
	}
	return pqtpke.CommitteePublicKeyFromKEMBundle(t, kemBundle)
}

// PQAggregateAndDecrypt aggregates committee decryption shares using the pre-verified
// cache (when available) and decrypts the inline AES-256-GCM ciphertext bytes.
func PQAggregateAndDecrypt(
	committee *pqtpke.CommitteePublicKey,
	env *pqtpke.VerifiableEnvelope,
	cache *pqtpke.VerifiedEnvelopeCache,
	ctx pqtpke.EnvelopeContext,
	nonce [EnvelopeV2NonceLen]byte,
	ciphertext []byte,
	shares []pqtpke.VerifiableDecryptionShare,
) ([]byte, []int, error) {
	if committee == nil {
		return nil, nil, ErrNoPubKey
	}
	if len(shares) < committee.Threshold {
		return nil, nil, ErrDecryptionShareNotEnough
	}
	if cache != nil {
		return pqtpke.AggregateDecryptWithCache(committee, ctx, env, cache, nonce, ciphertext, shares)
	}
	return pqtpke.AggregateDecryptVerifiable(committee, ctx, env, nonce, ciphertext, shares)
}
