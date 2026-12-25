package dbftutil

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/tpke"
)

// ExtraVersion denotes a version of block's Extra field. The content of Extra depends
// on this field.
type ExtraVersion byte

const (
	// ExtraVersionLen is a fixed number of extra-data prefix bytes reserved for dFBT block's
	// Extra versioning.
	ExtraVersionLen = 1
	// ExtraV0 is the zero version of block's Extra. Extra of this version includes sorted
	// list of validators addresses followed by BFT number validators signatures.
	ExtraV0 ExtraVersion = 0x00
	// ExtraV1 is the 1-st version of block's Extra. Extra of this version includes global
	// TPKE public key followed by aggregated validators' threshold signature.
	ExtraV1 ExtraVersion = 0x01
	// ExtraV2 is the 2-nd version of block's Extra. Extra of this version includes global
	// TPKE public key followed by aggregated validators' threshold signature compatible
	// with Ethereum CL.
	ExtraV2 ExtraVersion = 0x02
	// ExtraV3 is the 3-rd version of block's Extra (activated at NeoXPQAMEV).
	// Its 34-byte hashable prefix matches ExtraV1/ExtraV2:
	//   [0]     : ExtraV3 (0x03)
	//   [1]     : SignatureScheme (0x00 = ECDSA multisig, 0x01 = reserved for future PQ signatures)
	//   [2..34) : ECDSA NextConsensus hash for H+1
	// Followed by the parent block's LastCommit (t-of-n ECDSA multisig over H-1,
	// chosen deterministically by H's Primary) when parent is ExtraV3 and
	// parent.Number > 0. Block H's own Commit signatures are never appended to H's
	// Extra, keeping BlockHash(H) 100% deterministic across all nodes regardless
	// of Commit order.
	ExtraV3 ExtraVersion = 0x03
)

// ExtraV1SignatureScheme is a scheme of block signature (ECDSA multisignature or
// threshold / PQ signature) that is used for ExtraV1, ExtraV2, and ExtraV3 extra.
type ExtraV1SignatureScheme byte

const (
	// ExtraV1SignatureSchemeLen is the length of block signing scheme version for
	// ExtraV1 and ExtraV2 extra.
	ExtraV1SignatureSchemeLen = 1
	// ExtraV1ECDSAScheme denotes fallback ECDSA multisignature block signing scheme
	// for ExtraV1 and ExtraV2 extra.
	ExtraV1ECDSAScheme ExtraV1SignatureScheme = 0x00
	// ExtraV1ThresholdScheme denotes primary threshold signature block signing scheme
	// for ExtraV1 and ExtraV2 extra.
	ExtraV1ThresholdScheme ExtraV1SignatureScheme = 0x01

	// ExtraV3SignatureSchemeLen is the length of block signing scheme version for
	// ExtraV3 extra.
	ExtraV3SignatureSchemeLen = ExtraV1SignatureSchemeLen
	// ExtraV3ECDSAScheme denotes ECDSA multisignature block signing scheme for
	// ExtraV3 extra (reusing 0x00 from ExtraV1ECDSAScheme).
	ExtraV3ECDSAScheme = ExtraV1ECDSAScheme
	// ExtraV3PQScheme is reserved for future post-quantum block signatures in
	// ExtraV3 extra.
	ExtraV3PQScheme ExtraV1SignatureScheme = 0x01
)

// Constants denoting length of hashable part of block extra for different extra
// versions.
const (
	// HashableExtraV0Len is the length of hashable part of block extra data for
	// ExtraV0 extra version.
	HashableExtraV0Len = ExtraVersionLen
	// HashableExtraV1Len is the length of hashable part of block extra data for
	// ExtraV1 and ExtraV2 extra version.
	HashableExtraV1Len = ExtraVersionLen + ExtraV1SignatureSchemeLen + common.HashLength // signing version byte + fallback NextConsensus address
	// HashableExtraV3Len is the fixed prefix length of ExtraV3 before LastCommit,
	// reusing HashableExtraV1Len (ExtraVersionLen + ExtraV3SignatureSchemeLen + common.HashLength).
	HashableExtraV3Len = HashableExtraV1Len
)

var (
	// ErrUnexpectedExtraLen is returned if a block's extra-data section doesn't have
	// expected length.
	ErrUnexpectedExtraLen = errors.New("extra len is invalid")

	// ErrUnexpectedExtraVersion is returned when block's Extra version is unknown or
	// unexpected.
	ErrUnexpectedExtraVersion = errors.New("unexpected extra version")

	// ErrUnexpectedBlockSignatureScheme is returned when block's signing scheme is
	// unknown or unexpected.
	ErrUnexpectedBlockSignatureScheme = errors.New("unexpected block signing scheme for V1 extra")
)

// Extra is a type providing versioning extension methods over block extra data.
type Extra []byte

// Version returns version of block extra.
func (e Extra) Version() ExtraVersion {
	return ExtraVersion(e[0])
}

// SignatureScheme returns version of block signature for ExtraV1 and ExtraV2. It's no-op
// to apply this method to V0 extra.
func (e Extra) SignatureScheme() ExtraV1SignatureScheme {
	return ExtraV1SignatureScheme(e[1])
}

// IsExtraV3 reports whether extra has the ExtraV3 version prefix.
func IsExtraV3(extra []byte) bool {
	return len(extra) >= ExtraVersionLen && Extra(extra).Version() == ExtraV3
}

// ParseVersion validates the minimum hashable prefix length of Extra and returns its version.
func (e Extra) ParseVersion() (ExtraVersion, error) {
	if len(e) < ExtraVersionLen {
		return 0, fmt.Errorf("%w: got %d", ErrUnexpectedExtraLen, len(e))
	}
	v := e.Version()
	if (v == ExtraV1 || v == ExtraV2 || v == ExtraV3) && len(e) < HashableExtraV1Len {
		return 0, fmt.Errorf("%w: got %d", ErrUnexpectedExtraLen, len(e))
	}
	return v, nil
}

// ParseECDSAWitness parses a packed [vals (n*20B) | sigs (m*65B)] ECDSA BFT witness buffer.
func ParseECDSAWitness(buf []byte, n int) ([]common.Address, [][]byte, error) {
	var (
		m             = crypto.GetBFTHonestNodeCount(n)
		addrsBytesLen = common.AddressLength * n
		sigsBytesLen  = crypto.SignatureLength * m
		addrs         = make([]common.Address, n)
		sigs          = make([][]byte, m)
	)
	if len(buf) != addrsBytesLen+sigsBytesLen {
		return nil, nil, fmt.Errorf("invalid extra unhashable size: expected %d, got %d", addrsBytesLen+sigsBytesLen, len(buf))
	}
	// Recover Ethereum addresses of validators and their signatures, preserve
	// the order that was specified in the source extra, because validators are
	// sorted and NextConsensus depends on it.
	for i := range addrs {
		addrOffset := i * common.AddressLength
		copy(addrs[i][:], buf[addrOffset:addrOffset+common.AddressLength])
	}
	for i := range sigs {
		sigOffset := len(buf) - sigsBytesLen + i*crypto.SignatureLength
		sigs[i] = buf[sigOffset : sigOffset+crypto.SignatureLength]
	}
	return addrs, sigs, nil
}

// LastCommitSigners returns the parent block's validator addresses and ECDSA
// signatures from ExtraV3's LastCommit section.
func (e Extra) LastCommitSigners(n int) ([]common.Address, [][]byte, error) {
	if len(e) < HashableExtraV3Len {
		return nil, nil, fmt.Errorf("%w: got %d", ErrUnexpectedExtraLen, len(e))
	}
	if e.Version() != ExtraV3 {
		return nil, nil, fmt.Errorf("%w: expected %d, got %d", ErrUnexpectedExtraVersion, ExtraV3, e.Version())
	}
	if ss := e.SignatureScheme(); ss != ExtraV3ECDSAScheme {
		return nil, nil, fmt.Errorf("%w: expected %d, got %d", ErrUnexpectedBlockSignatureScheme, ExtraV3ECDSAScheme, ss)
	}
	return ParseECDSAWitness(e[HashableExtraV3Len:], n)
}

// ECDSASigners returns ECDSA multisignature signers and signatures from Extra depending
// on the number of validators.
func (e Extra) ECDSASigners(n int) ([]common.Address, [][]byte, error) {
	v, err := e.ParseVersion()
	if err != nil {
		return nil, nil, err
	}
	var buf []byte
	switch v {
	case ExtraV0:
		if len(e) < HashableExtraV0Len {
			return nil, nil, fmt.Errorf("%w: got %d", ErrUnexpectedExtraLen, len(e))
		}
		buf = e[HashableExtraV0Len:]
	case ExtraV1, ExtraV2:
		if len(e) < HashableExtraV1Len {
			return nil, nil, fmt.Errorf("%w: got %d", ErrUnexpectedExtraLen, len(e))
		}
		if e.SignatureScheme() != ExtraV1ECDSAScheme {
			return nil, nil, fmt.Errorf("ECDSA signers can't be recovered for threshold-based block signature scheme")
		}
		buf = e[HashableExtraV1Len:]
	default:
		return nil, nil, fmt.Errorf("%w: %d", ErrUnexpectedExtraVersion, v)
	}
	return ParseECDSAWitness(buf, n)
}

// ThresholdSigners returns global public key and threshold signature.
func (e Extra) ThresholdSigners() (*tpke.PublicKey, *tpke.Signature, error) {
	v, err := e.ParseVersion()
	if err != nil {
		return nil, nil, err
	}
	if v != ExtraV1 && v != ExtraV2 {
		return nil, nil, fmt.Errorf("%w: expected %d or %d, got %d", ErrUnexpectedExtraVersion, ExtraV1, ExtraV2, v)
	}
	if len(e) != HashableExtraV1Len+tpke.PublicKeyLen+tpke.SignatureLen {
		return nil, nil, fmt.Errorf("%w: %d", ErrUnexpectedExtraLen, len(e))
	}
	if ss := e.SignatureScheme(); ss != ExtraV1ThresholdScheme {
		return nil, nil, fmt.Errorf("%w: expected %d, got %d", ErrUnexpectedBlockSignatureScheme, ExtraV1ThresholdScheme, ss)
	}
	pubOffset := HashableExtraV1Len
	// Recover global public key and threshold signature.
	pub, err := tpke.NewPublicKeyFromBytes(e[pubOffset : pubOffset+tpke.PublicKeyLen])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode public key: %w", err)
	}
	sigOffset := len(e) - tpke.SignatureLen
	sig, err := tpke.NewSignatureFromBytes(e[sigOffset : sigOffset+tpke.SignatureLen])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode signature: %w", err)
	}

	return pub, sig, nil
}

// Encodable represents a minimum sufficient interface required from public consensus
// node identifier to construct next consensus address.
type Encodable interface {
	Bytes() []byte
}

// GetNextConsensusHash returns hash of the given next consensus members. nextBlockVals
// must be sorted by their consensus weight.
func GetNextConsensusHash[T Encodable](nextBlockVals []T) common.Hash {
	return common.BytesToHash(crypto.Keccak256(FlattenAddresses(nextBlockVals)))
}

// FlattenAddresses flattens provided addresses in a byte raw.
func FlattenAddresses[T Encodable](vals []T) []byte {
	var res []byte
	for _, v := range vals {
		res = append(res, v.Bytes()...)
	}
	return res
}
