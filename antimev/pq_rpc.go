package antimev

import (
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"golang.org/x/crypto/sha3"
)

const (
	// PQPreEpochSwitchWindow is the number of blocks before nextEpochStartHeight
	// during which TxPool rejects newly incoming envelopes encrypted for the
	// outgoing epoch and clients are instructed to encrypt for pendingRound.
	PQPreEpochSwitchWindow uint64 = 10
)

var (
	ErrInvalidPQUploadAuth = errors.New("invalid PQ upload authorization signature")
	ErrPQEpochRotation     = errors.New("PQ envelope targets outgoing epoch during pre-epoch rotation window")
)

// PQCommitteeInfo is returned by eth_pqCommittee so wallets/dApps can fetch
// the active (and pending, when available) ML-KEM-768 committee public keys.
type PQCommitteeInfo struct {
	CurrentRound         uint32          `json:"currentRound"`
	PendingRound         uint32          `json:"pendingRound,omitempty"`
	UsePending           bool            `json:"usePending"`
	CommitteeID          common.Hash     `json:"committeeId"`
	PendingCommitteeID   *common.Hash    `json:"pendingCommitteeId,omitempty"`
	Threshold            int             `json:"threshold"`
	Total                int             `json:"total"`
	PubKeys              []hexutil.Bytes `json:"pubKeys"`
	PendingPubKeys       []hexutil.Bytes `json:"pendingPubKeys,omitempty"`
	NextEpochStartHeight uint64          `json:"nextEpochStartHeight"`
}

// UploadPQEnvelopeArgs is the request payload for eth_uploadPQEnvelope.
type UploadPQEnvelopeArgs struct {
	Epoch       uint32         `json:"epoch"`
	GasLimit    uint32         `json:"gasLimit"`
	InnerTxHash common.Hash    `json:"innerTxHash"`
	Sender      common.Address `json:"sender"`
	Nonce       hexutil.Uint64 `json:"nonce"`
	AuthSig     hexutil.Bytes  `json:"authSig"`
	Sidecar     hexutil.Bytes  `json:"sidecar"`
}

// ComputePQSidecarHash returns SHA3-256(rawSidecar), matching VerifiableEnvelope.EnvelopeHash().
func ComputePQSidecarHash(rawSidecar []byte) common.Hash {
	h := sha3.New256()
	h.Write(rawSidecar)
	var out common.Hash
	h.Sum(out[:0])
	return out
}

// PQUploadAuthDigest computes the 32-byte digest signed by the sender to authorize
// an eth_uploadPQEnvelope RPC call before the node runs MPCitH-VE verification:
// keccak256("neox-pq-upload-v1" || epoch(4B) || envelopeHash(32B)).
func PQUploadAuthDigest(epoch uint32, envelopeHash common.Hash) common.Hash {
	var ep [4]byte
	binary.BigEndian.PutUint32(ep[:], epoch)
	return crypto.Keccak256Hash([]byte("neox-pq-upload-v1"), ep[:], envelopeHash.Bytes())
}

// SignPQUploadAuth signs the upload authorization digest with privKey.
func SignPQUploadAuth(privKey *ecdsa.PrivateKey, epoch uint32, envelopeHash common.Hash) ([]byte, error) {
	digest := PQUploadAuthDigest(epoch, envelopeHash)
	return crypto.Sign(digest.Bytes(), privKey)
}

// VerifyPQUploadAuthSig verifies that authSig is a valid 65-byte secp256k1 signature
// by expectedSender over PQUploadAuthDigest(epoch, envelopeHash).
func VerifyPQUploadAuthSig(expectedSender common.Address, epoch uint32, envelopeHash common.Hash, authSig []byte) error {
	if len(authSig) != crypto.SignatureLength {
		return fmt.Errorf("%w: length %d", ErrInvalidPQUploadAuth, len(authSig))
	}
	sig := make([]byte, crypto.SignatureLength)
	copy(sig, authSig)
	if sig[64] >= 27 {
		sig[64] -= 27
	}
	if sig[64] > 1 {
		return fmt.Errorf("%w: invalid recovery id %d", ErrInvalidPQUploadAuth, authSig[64])
	}
	digest := PQUploadAuthDigest(epoch, envelopeHash)
	pub, err := crypto.SigToPub(digest.Bytes(), sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPQUploadAuth, err)
	}
	if crypto.PubkeyToAddress(*pub) != expectedSender {
		return fmt.Errorf("%w: signer mismatch", ErrInvalidPQUploadAuth)
	}
	return nil
}

// PQEnvelopeContextFromBytes decodes a canonical 68-byte EnvelopeContext.
func PQEnvelopeContextFromBytes(raw []byte) (pqtpke.EnvelopeContext, error) {
	if len(raw) != pqtpke.EnvelopeContextBytes {
		return pqtpke.EnvelopeContext{}, fmt.Errorf("%w: context length %d", ErrInvalidPQEnvelope, len(raw))
	}
	var ctx pqtpke.EnvelopeContext
	ctx.Epoch = binary.BigEndian.Uint32(raw[0:4])
	ctx.GasLimit = binary.BigEndian.Uint32(raw[4:8])
	copy(ctx.InnerTxHash[:], raw[8:40])
	copy(ctx.Sender[:], raw[40:60])
	ctx.TxNonce = binary.BigEndian.Uint64(raw[60:68])
	return ctx, nil
}
