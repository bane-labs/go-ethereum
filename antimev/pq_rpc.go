package antimev

import (
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"

	coreaccounts "github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"golang.org/x/crypto/sha3"
)

var (
	ErrInvalidPQUploadAuth = errors.New("invalid PQ upload authorization signature")
	ErrPQEpochRotation     = errors.New("PQ envelope epoch does not match current round")
)

// PQCommitteeInfo is returned by eth_pqCommittee so wallets/dApps can fetch
// the active ML-KEM-768 committee public keys.
type PQCommitteeInfo struct {
	CurrentRound         uint32          `json:"currentRound"`
	CommitteeID          common.Hash     `json:"committeeId"`
	Threshold            int             `json:"threshold"`
	Total                int             `json:"total"`
	PubKeys              []hexutil.Bytes `json:"pubKeys"`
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

// PQUploadAuthMessage returns the human-readable EIP-191 personal_sign message
// authorizing an eth_uploadPQEnvelope RPC call:
// "neox-pq-upload-v1:<chainID>:<epoch>:<envelopeHash>"
// where chainID and epoch are decimal integers and envelopeHash is lowercase 0x-hex.
func PQUploadAuthMessage(chainID *big.Int, epoch uint32, envelopeHash common.Hash) []byte {
	cid := "0"
	if chainID != nil {
		cid = chainID.String()
	}
	return fmt.Appendf(nil, "neox-pq-upload-v1:%s:%d:%s", cid, epoch, strings.ToLower(envelopeHash.Hex()))
}

// PQUploadAuthDigest computes the EIP-191 personal_sign digest
// (accounts.TextHash(PQUploadAuthMessage(...))) verified before running MPCitH-VE
// proof verification on eth_uploadPQEnvelope.
func PQUploadAuthDigest(chainID *big.Int, epoch uint32, envelopeHash common.Hash) common.Hash {
	return common.BytesToHash(coreaccounts.TextHash(PQUploadAuthMessage(chainID, epoch, envelopeHash)))
}

// SignPQUploadAuth signs the upload authorization digest with privKey.
func SignPQUploadAuth(privKey *ecdsa.PrivateKey, chainID *big.Int, epoch uint32, envelopeHash common.Hash) ([]byte, error) {
	digest := PQUploadAuthDigest(chainID, epoch, envelopeHash)
	return crypto.Sign(digest.Bytes(), privKey)
}

// VerifyPQUploadAuthSig verifies that authSig is a valid canonical (low-s) 65-byte
// secp256k1 signature by expectedSender over PQUploadAuthDigest(chainID, epoch, envelopeHash).
func VerifyPQUploadAuthSig(expectedSender common.Address, chainID *big.Int, epoch uint32, envelopeHash common.Hash, authSig []byte) error {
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
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	if !crypto.ValidateSignatureValues(sig[64], r, s, true) {
		return fmt.Errorf("%w: invalid or malleable signature values", ErrInvalidPQUploadAuth)
	}
	digest := PQUploadAuthDigest(chainID, epoch, envelopeHash)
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
