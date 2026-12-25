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

// VerifyHeaders performs a light verification of the given headers, which
// only checks the signatures and NextConsensus, if the signature is valid, then
// we believe the header is acknowledged by trusted nodes and thus is valid.
// Ref https://github.com/bane-labs/go-ethereum/issues/453.
func VerifyHeaders(headers []*types.Header) bool {
	if len(headers) < 2 {
		return true
	}
	for i, current := range headers[1:] {
		parent := headers[i]
		// Check basic
		if current.ParentHash != parent.Hash() {
			return false
		}
		if current.Number.Cmp(new(big.Int).Add(parent.Number, big.NewInt(1))) != 0 {
			return false
		}
		if current.Time < parent.Time {
			return false
		}
		extra := dbftutil.Extra(current.Extra)
		v, err := extra.ParseVersion()
		if err != nil {
			return false
		}
		parentExtra := dbftutil.Extra(parent.Extra)
		pv, err := parentExtra.ParseVersion()
		if err != nil {
			return false
		}
		// Enforce monotonic non-decreasing Extra versions (ExtraV0 <= ExtraV1 <= ExtraV2 <= ExtraV3)
		// across all transitions, blocking downgrade bridge attacks such as ExtraV3 -> ExtraV0/V1/V2.
		if v < pv {
			return false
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
				return false
			}
			// Get CNs and sigs
			addrBytes := extra[dbftutil.HashableExtraV0Len : dbftutil.HashableExtraV0Len+n*common.AddressLength]
			sigBytes := extra[dbftutil.HashableExtraV0Len+n*common.AddressLength:]
			addrs := make([]common.Address, n)
			for i := range addrs {
				copy(addrs[i][:], addrBytes[i*common.AddressLength:(i+1)*common.AddressLength])
			}
			sigs := make([][]byte, f)
			for i := range sigs {
				sigs[i] = sigBytes[i*crypto.SignatureLength : (i+1)*crypto.SignatureLength]
			}
			// Verify CNs
			exactConsensus := common.BytesToHash(crypto.Keccak256(addrBytes))
			expectConsensus := parent.MixDigest
			if exactConsensus != expectConsensus {
				return false
			}
			// Get seal hash
			b := new(bytes.Buffer)
			dbft.EncodeSigHeader(b, current)
			hasher := sha3.NewLegacyKeccak256()
			hasher.Write(b.Bytes())
			// Verify sigs
			if !verifyMultiSigs(hasher.Sum(nil), sigs, addrs) {
				return false
			}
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
					return false
				}
				// Get CNs and sigs
				addrBytes := extra[dbftutil.HashableExtraV1Len : dbftutil.HashableExtraV1Len+n*common.AddressLength]
				sigBytes := extra[dbftutil.HashableExtraV1Len+n*common.AddressLength:]
				addrs := make([]common.Address, n)
				for i := range addrs {
					copy(addrs[i][:], addrBytes[i*common.AddressLength:(i+1)*common.AddressLength])
				}
				sigs := make([][]byte, f)
				for i := range sigs {
					sigs[i] = sigBytes[i*crypto.SignatureLength : (i+1)*crypto.SignatureLength]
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
					return false
				}
				if exactConsensus != expectConsensus {
					return false
				}
				// Get seal hash
				b := new(bytes.Buffer)
				dbft.EncodeSigHeader(b, current)
				hasher := sha3.NewLegacyKeccak256()
				hasher.Write(b.Bytes())
				// Verify sigs
				if !verifyMultiSigs(hasher.Sum(nil), sigs, addrs) {
					return false
				}
			case dbftutil.ExtraV1ThresholdScheme:
				// Check format
				if len(extra) != dbftutil.HashableExtraV1Len+tpke.PublicKeyLen+tpke.SignatureLen {
					return false
				}
				// Get global public key and sig
				pubBytes := extra[dbftutil.HashableExtraV1Len : dbftutil.HashableExtraV1Len+tpke.PublicKeyLen]
				sigBytes := extra[dbftutil.HashableExtraV1Len+tpke.PublicKeyLen : dbftutil.HashableExtraV1Len+tpke.PublicKeyLen+tpke.SignatureLen]
				pk := new(bls12381.G1Affine)
				_, err := pk.SetBytes(pubBytes)
				if err != nil {
					return false
				}
				sig := new(bls12381.G2Affine)
				_, err = sig.SetBytes(sigBytes)
				if err != nil {
					return false
				}
				// Verify global public key
				exactConsensus := common.BytesToHash(crypto.Keccak256(pubBytes))
				expectConsensus := parent.MixDigest
				if exactConsensus != expectConsensus {
					return false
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
					return false
				}
			default:
				return false
			}
		case dbftutil.ExtraV3:
			// ExtraV3 does not carry block H's own Commit signatures; H is certified
			// by H+1's LastCommit verified against H-1's committed ECDSA NextConsensus.
			// Therefore a 2-header ExtraV3 batch [parent, current] has no cryptographic
			// proof binding current to parent's validator set and must be rejected.
			if len(headers) < 3 {
				return false
			}
			if extra.SignatureScheme() != dbftutil.ExtraV3ECDSAScheme {
				return false
			}
			extraNC := common.BytesToHash(extra[dbftutil.ExtraVersionLen+dbftutil.ExtraV3SignatureSchemeLen : dbftutil.HashableExtraV3Len])
			if current.MixDigest == (common.Hash{}) || extraNC == (common.Hash{}) || current.MixDigest != extraNC {
				return false
			}
			if pv != dbftutil.ExtraV3 || parent.Number.Sign() == 0 {
				if len(extra) != dbftutil.HashableExtraV3Len {
					return false
				}
				// A transition ExtraV3 block carries no LastCommit; it is only
				// certified when followed by a child ExtraV3 block carrying
				// LastCommit(current). Never accept it as the sequence tip.
				if i == len(headers)-2 {
					return false
				}
				continue
			}
			if parentExtra.SignatureScheme() != dbftutil.ExtraV3ECDSAScheme {
				return false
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
				return false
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
			// Verify that LastCommit's validator set matches grandparent's committed
			// ECDSA NextConsensus. For i == 0, len(headers) >= 3 guarantees that i == 1
			// verifies headers[2]'s LastCommit(headers[1]) against headers[0]'s committed
			// ECDSA NextConsensus.
			if i >= 1 {
				grandparent := headers[i-1]
				gpExtra := dbftutil.Extra(grandparent.Extra)
				gpv, err := gpExtra.ParseVersion()
				if err != nil {
					return false
				}
				var expectConsensus common.Hash
				switch gpv {
				case dbftutil.ExtraV0:
					expectConsensus = grandparent.MixDigest
				case dbftutil.ExtraV1, dbftutil.ExtraV2, dbftutil.ExtraV3:
					expectConsensus = common.BytesToHash(grandparent.Extra[2 : 2+common.HashLength])
				default:
					return false
				}
				if common.BytesToHash(crypto.Keccak256(addrBytes)) != expectConsensus {
					return false
				}
			}
			if !verifyMultiSigs(dbft.HonestSealHashV0(parent).Bytes(), sigs, addrs) {
				return false
			}
		default:
			return false
		}
	}
	return true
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
