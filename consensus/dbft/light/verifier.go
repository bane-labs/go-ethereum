package light

import (
	"bytes"
	"math/big"
	"sort"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/tpke"
	"golang.org/x/crypto/sha3"
)

// Only three different network sizes are supported in light verification.
// We don't support dynamically computed results, because not all customized
// size are healthy and safe to use.
const SingleCNAddrSigLen = common.AddressLength + crypto.SignatureLength
const FourCNAddrSigLen = 4*common.AddressLength + 3*crypto.SignatureLength
const SevenCNAddrSigLen = 7*common.AddressLength + 5*crypto.SignatureLength

// VerifyHeaders reports whether headers form a valid light-client chain that
// cryptographically certifies at least one header beyond headers[0] (or has
// fewer than 2 headers) and does not terminate on an uncertified ExtraV3
// transition block.
// Ref https://github.com/bane-labs/go-ethereum/issues/453.
func VerifyHeaders(headers []*types.Header) bool {
	if len(headers) < 2 {
		return true
	}
	certified, ok := VerifyHeadersCertified(headers)
	if !ok || certified == 0 {
		return false
	}
	last := headers[len(headers)-1]
	prev := headers[len(headers)-2]
	if dbftutil.IsExtraV3(last.Extra) && (!dbftutil.IsExtraV3(prev.Extra) || prev.Number.Sign() == 0) {
		return false
	}
	return true
}

// VerifyHeadersCertified validates a contiguous sequence of headers anchored at
// headers[0] and returns the highest index in headers cryptographically
// certified against the anchor chain. It returns (-1, false) if any header has
// an invalid link, version downgrade, malformed extra, or invalid signature.
//
// For ExtraV0/V1/V2, each verified header certifies itself (certified = i+1).
// For ExtraV3, a block is certified by its child's LastCommit against its
// parent's committed ECDSA NextConsensus (certified = i); a transition ExtraV3
// block carries no LastCommit and does not advance certified until followed by
// a valid ExtraV3 child.
func VerifyHeadersCertified(headers []*types.Header) (int, bool) {
	if len(headers) < 2 {
		return 0, true
	}
	certified := 0
	for i, current := range headers[1:] {
		parent := headers[i]
		// Check basic
		if current == nil || parent == nil || current.Number == nil || parent.Number == nil {
			return -1, false
		}
		if current.ParentHash != parent.Hash() {
			return -1, false
		}
		if current.Number.Cmp(new(big.Int).Add(parent.Number, big.NewInt(1))) != 0 {
			return -1, false
		}
		if current.Time < parent.Time {
			return -1, false
		}
		extra := dbftutil.Extra(current.Extra)
		v, err := extra.ParseVersion()
		if err != nil {
			return -1, false
		}
		parentExtra := dbftutil.Extra(parent.Extra)
		pv, err := parentExtra.ParseVersion()
		if err != nil {
			return -1, false
		}
		// Enforce monotonic non-decreasing Extra versions (ExtraV0 <= ExtraV1 <= ExtraV2 <= ExtraV3)
		// across all transitions, blocking downgrade bridge attacks such as ExtraV3 -> ExtraV0/V1/V2.
		if v < pv {
			return -1, false
		}

		switch v {
		case dbftutil.ExtraV0:
			// Check format
			var n, f int
			switch len(extra) - dbftutil.HashableExtraV0Len {
			case SingleCNAddrSigLen:
				n, f = 1, 1
			case FourCNAddrSigLen:
				n, f = 4, 3
			case SevenCNAddrSigLen:
				n, f = 7, 5
			default:
				return -1, false
			}
			// Get CNs and sigs
			addrBytes := extra[dbftutil.HashableExtraV0Len : dbftutil.HashableExtraV0Len+n*common.AddressLength]
			sigBytes := extra[dbftutil.HashableExtraV0Len+n*common.AddressLength:]
			addrs := make([]common.Address, n)
			for j := range addrs {
				copy(addrs[j][:], addrBytes[j*common.AddressLength:(j+1)*common.AddressLength])
			}
			sigs := make([][]byte, f)
			for j := range sigs {
				sigs[j] = sigBytes[j*crypto.SignatureLength : (j+1)*crypto.SignatureLength]
			}
			// Verify CNs
			exactConsensus := common.BytesToHash(crypto.Keccak256(addrBytes))
			expectConsensus := parent.MixDigest
			if exactConsensus != expectConsensus {
				return -1, false
			}
			// Get seal hash
			b := new(bytes.Buffer)
			dbft.EncodeSigHeader(b, current)
			hasher := sha3.NewLegacyKeccak256()
			hasher.Write(b.Bytes())
			// Verify sigs
			if !verifyMultiSigs(hasher.Sum(nil), sigs, addrs) {
				return -1, false
			}
			certified = i + 1
		case dbftutil.ExtraV1, dbftutil.ExtraV2:
			switch extra.SignatureScheme() {
			case dbftutil.ExtraV1ECDSAScheme:
				// Check format
				var n, f int
				switch len(extra) - dbftutil.HashableExtraV1Len {
				case SingleCNAddrSigLen:
					n, f = 1, 1
				case FourCNAddrSigLen:
					n, f = 4, 3
				case SevenCNAddrSigLen:
					n, f = 7, 5
				default:
					return -1, false
				}
				// Get CNs and sigs
				addrBytes := extra[dbftutil.HashableExtraV1Len : dbftutil.HashableExtraV1Len+n*common.AddressLength]
				sigBytes := extra[dbftutil.HashableExtraV1Len+n*common.AddressLength:]
				addrs := make([]common.Address, n)
				for j := range addrs {
					copy(addrs[j][:], addrBytes[j*common.AddressLength:(j+1)*common.AddressLength])
				}
				sigs := make([][]byte, f)
				for j := range sigs {
					sigs[j] = sigBytes[j*crypto.SignatureLength : (j+1)*crypto.SignatureLength]
				}
				// Verify CNs
				exactConsensus := common.BytesToHash(crypto.Keccak256(addrBytes))
				var expectConsensus common.Hash
				switch pv {
				case dbftutil.ExtraV0:
					expectConsensus = parent.MixDigest
				case dbftutil.ExtraV1, dbftutil.ExtraV2:
					expectConsensus = common.BytesToHash(parent.Extra[2 : 2+common.HashLength])
				default:
					return -1, false
				}
				if exactConsensus != expectConsensus {
					return -1, false
				}
				// Get seal hash
				b := new(bytes.Buffer)
				dbft.EncodeSigHeader(b, current)
				hasher := sha3.NewLegacyKeccak256()
				hasher.Write(b.Bytes())
				// Verify sigs
				if !verifyMultiSigs(hasher.Sum(nil), sigs, addrs) {
					return -1, false
				}
				certified = i + 1
			case dbftutil.ExtraV1ThresholdScheme:
				// Check format
				if len(extra) != dbftutil.HashableExtraV1Len+tpke.PublicKeyLen+tpke.SignatureLen {
					return -1, false
				}
				// Get global public key and sig
				pubBytes := extra[dbftutil.HashableExtraV1Len : dbftutil.HashableExtraV1Len+tpke.PublicKeyLen]
				sigBytes := extra[dbftutil.HashableExtraV1Len+tpke.PublicKeyLen : dbftutil.HashableExtraV1Len+tpke.PublicKeyLen+tpke.SignatureLen]
				pk := new(bls12381.G1Affine)
				_, err := pk.SetBytes(pubBytes)
				if err != nil {
					return -1, false
				}
				sig := new(bls12381.G2Affine)
				_, err = sig.SetBytes(sigBytes)
				if err != nil {
					return -1, false
				}
				// Verify global public key
				exactConsensus := common.BytesToHash(crypto.Keccak256(pubBytes))
				expectConsensus := parent.MixDigest
				if exactConsensus != expectConsensus {
					return -1, false
				}
				// Get seal hash
				b := new(bytes.Buffer)
				dbft.EncodeSigHeader(b, current)
				hash, _ := bls12381.HashToG2(b.Bytes(), tpke.Domain)
				// Negate the sig in V1
				if extra.Version() == dbftutil.ExtraV1 {
					sig.Neg(sig)
				}
				// Verify sig
				if !verifyBLSSig(hash, sig, pk) {
					return -1, false
				}
				certified = i + 1
			default:
				return -1, false
			}
		case dbftutil.ExtraV3:
			if extra.SignatureScheme() != dbftutil.ExtraV3ECDSAScheme {
				return -1, false
			}
			extraNC := common.BytesToHash(extra[dbftutil.ExtraVersionLen+dbftutil.ExtraV3SignatureSchemeLen : dbftutil.HashableExtraV3Len])
			if current.MixDigest == (common.Hash{}) || extraNC == (common.Hash{}) || current.MixDigest != extraNC {
				return -1, false
			}
			if pv != dbftutil.ExtraV3 || parent.Number.Sign() == 0 {
				if len(extra) != dbftutil.HashableExtraV3Len {
					return -1, false
				}
				// Transition ExtraV3 block carries no LastCommit; it is certified
				// once followed by a valid ExtraV3 child.
				continue
			}
			if parentExtra.SignatureScheme() != dbftutil.ExtraV3ECDSAScheme {
				return -1, false
			}
			var n, f int
			switch len(extra) - dbftutil.HashableExtraV3Len {
			case SingleCNAddrSigLen:
				n, f = 1, 1
			case FourCNAddrSigLen:
				n, f = 4, 3
			case SevenCNAddrSigLen:
				n, f = 7, 5
			default:
				return -1, false
			}
			addrBytes := extra[dbftutil.HashableExtraV3Len : dbftutil.HashableExtraV3Len+n*common.AddressLength]
			sigBytes := extra[dbftutil.HashableExtraV3Len+n*common.AddressLength:]
			addrs := make([]common.Address, n)
			for j := range addrs {
				copy(addrs[j][:], addrBytes[j*common.AddressLength:(j+1)*common.AddressLength])
			}
			sigs := make([][]byte, f)
			for j := range sigs {
				sigs[j] = sigBytes[j*crypto.SignatureLength : (j+1)*crypto.SignatureLength]
			}
			if !verifyMultiSigs(dbft.HonestSealHashV0(parent).Bytes(), sigs, addrs) {
				return -1, false
			}
			// Verify that LastCommit's validator set matches grandparent's committed
			// ECDSA NextConsensus. Only then is parent (index i) cryptographically
			// certified against the anchor chain.
			if i >= 1 {
				grandparent := headers[i-1]
				gpExtra := dbftutil.Extra(grandparent.Extra)
				gpv, err := gpExtra.ParseVersion()
				if err != nil {
					return -1, false
				}
				var expectConsensus common.Hash
				switch gpv {
				case dbftutil.ExtraV0:
					expectConsensus = grandparent.MixDigest
				case dbftutil.ExtraV1, dbftutil.ExtraV2, dbftutil.ExtraV3:
					expectConsensus = common.BytesToHash(grandparent.Extra[2 : 2+common.HashLength])
				default:
					return -1, false
				}
				if common.BytesToHash(crypto.Keccak256(addrBytes)) != expectConsensus {
					return -1, false
				}
				certified = i
			}
		default:
			return -1, false
		}
	}
	return certified, true
}

func verifyMultiSigs(hash []byte, sigs [][]byte, addrs []common.Address) bool {
	signers := make([]common.Address, len(sigs))
	for i := range signers {
		pubkey, err := crypto.Ecrecover(hash, sigs[i])
		if err != nil {
			return false
		}
		signers[i] = crypto.PubkeyBytesToAddress(pubkey)
	}
	sort.Slice(signers, func(i, j int) bool {
		return bytes.Compare(signers[i][:], signers[j][:]) < 0
	})
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})
	var vi int
	for si := range signers {
		var match bool
		for vi < len(addrs) {
			if addrs[vi] == signers[si] {
				match = true
			}
			vi++
			if match {
				break
			}
		}
		if !match {
			return false
		}
	}
	return true
}

func verifyBLSSig(hash bls12381.G2Affine, sig *bls12381.G2Affine, pub *bls12381.G1Affine) bool {
	_, _, g1, _ := bls12381.Generators()
	g1.Neg(&g1)
	// e(pk,g2Hash)=e(g1,sig)
	ok, err := bls12381.PairingCheck([]bls12381.G1Affine{*pub, g1}, []bls12381.G2Affine{hash, *sig})
	if err != nil {
		return false
	}
	return ok
}
