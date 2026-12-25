package pqtpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/sha3"
)

const (
	// 168-bit+ PQ MPCitH-VE parameters (NIST Level 3 aligned):
	// ML-KEM-768 (192-bit KEM), N = 64 MPC parties (log2(N) = 6), tau = 28 repetitions -> (1/64)^28 = 2^-168 soundness,
	// 24-byte (192-bit) GGM seed tree nodes, and SHA3-384 (192-bit collision resistance) commitments without redundant Salt.
	MPCParties                     = 64
	MPCLogParties                  = 6
	MPCRepetitions                 = 28
	MPCSeedSize                    = 24
	MPCCommitSize                  = 48
	EnvelopeContextBytes           = 4 + 4 + 32 + 20 + 8
	VerifiableNodePackageBytes     = mlkem768.CiphertextSize + AESKeySize + MPCCommitSize
	VerifiableDecryptionShareBytes = MPCRepetitions * AESKeySize
	MaxVerifiableCiphertextBytes   = 1024 * 1024
	VerifiableEnvelopeVersion      = uint8(1)
)

// ErrCiphertextAuthFailed is returned when at least committee.Threshold
// commitment-verified shares were recovered (uniquely determining the AES key),
// yet AES-256-GCM authentication still failed across all such repetitions.
// Waiting for additional shares cannot change the outcome, so callers should
// deterministically fall back to GovReward just like V1 AESDecrypt failures.
var ErrCiphertextAuthFailed = errors.New("pqtpke: ciphertext authentication failed")

// ErrCiphertextHashMismatch is returned when an external (nonce, ciphertext)
// pair does not match the CiphertextHash bound into a VerifiableEnvelope proof.
var ErrCiphertextHashMismatch = errors.New("pqtpke: ciphertext hash mismatch")

// ComputeCiphertextHash returns the canonical 32-byte SHA3-256 digest binding
// an on-chain V2 Envelope's AES-256-GCM (nonce || ciphertext) to its off-chain
// MPCitH-VE VerifiableEnvelope proof sidecar.
func ComputeCiphertextHash(nonce [12]byte, ciphertext []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte("pqtpke-ct-hash-v2"))
	h.Write(nonce[:])
	h.Write(ciphertext)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// EnvelopeContext binds a PQSidecar cryptographically to a unique on-chain Envelope transaction,
// preventing sidecar hijacking or replay across senders, nonces, epochs, or inner transactions.
type EnvelopeContext struct {
	Epoch       uint32
	GasLimit    uint32
	InnerTxHash [32]byte
	Sender      [20]byte
	TxNonce     uint64
}

// Bytes returns the canonical 68-byte big-endian encoding of EnvelopeContext.
func (c EnvelopeContext) Bytes() [EnvelopeContextBytes]byte {
	var out [EnvelopeContextBytes]byte
	binary.BigEndian.PutUint32(out[0:4], c.Epoch)
	binary.BigEndian.PutUint32(out[4:8], c.GasLimit)
	copy(out[8:40], c.InnerTxHash[:])
	copy(out[40:60], c.Sender[:])
	binary.BigEndian.PutUint64(out[60:68], c.TxNonce)
	return out
}

// VerifiableNodePackage is the compact, salt-free ML-KEM-768 package for one node in MPCitH-VE.
type VerifiableNodePackage struct {
	KEMCT       [mlkem768.CiphertextSize]byte
	MaskedShare [AESKeySize]byte
	Commit      [MPCCommitSize]byte
}

// VerifiableRepProof holds the MPCitH-VE opening, Rain-8 Baum-Nof check transcript,
// and unopened ML-KEM-768 packages for one repetition.
type VerifiableRepProof struct {
	HiddenParty      uint8
	SeedOpening      [MPCLogParties][MPCSeedSize]byte
	DeltaPoly        []byte                   // AESKeySize * Threshold bytes iff HiddenParty != 0
	DeltaZ           [rainRounds - 1][32]byte // party 0 inversion witness corrections (always present)
	DeltaC           [32]byte                 // party 0 batched inner-product mask correction (always present)
	Alpha            [rainRounds][32]byte     // Round 2 masked inputs alpha_r = eps_r * x_r ^ a_r
	UnopenedPackages []VerifiableNodePackage  // committee.Total packages for HiddenParty
}

// VerifiableEnvelope stores the 168-bit MPCitH-VE proof, Rain-8 cross-repetition
// key-binding tag, and RepHashes bound to an on-chain AES-256-GCM ciphertext via
// CiphertextHash, without carrying variable-length ciphertext in the off-chain sidecar.
type VerifiableEnvelope struct {
	CommitteeID    [32]byte // committee.KEMCommitteeID()
	CiphertextHash [32]byte // ComputeCiphertextHash(nonce, ciphertext)
	KeyTag         [32]byte // Rain-8 binding tag y = Rain8(seedKey, committeeID, txCtx)
	RepHashes      [MPCRepetitions][MPCCommitSize]byte
	RepProofs      [MPCRepetitions]VerifiableRepProof
}

// VerifiedEnvelopeCache holds precomputed values from VerifyEnvelopeProof so consensus
// decryption can skip re-running verification.
type VerifiedEnvelopeCache struct {
	EnvelopeHash [32]byte
	OpenedXORs   [MPCRepetitions][][AESKeySize]byte
}

// VerifiableDecryptionShare is produced non-interactively by a single committee node.
// Its wire payload is fixed at 28 * 32 = 896 bytes per envelope.
type VerifiableDecryptionShare struct {
	NodeID int
	Shares [MPCRepetitions][AESKeySize]byte
}

// MarshalSharePayload encodes the fixed 896-byte share payload for dBFT PreCommit messages.
func (s *VerifiableDecryptionShare) MarshalSharePayload() [VerifiableDecryptionShareBytes]byte {
	var out [VerifiableDecryptionShareBytes]byte
	for j := 0; j < MPCRepetitions; j++ {
		copy(out[j*AESKeySize:(j+1)*AESKeySize], s.Shares[j][:])
	}
	return out
}

// UnmarshalSharePayload decodes an 896-byte PreCommit share payload for the given nodeID.
func UnmarshalSharePayload(nodeID int, payload []byte) (*VerifiableDecryptionShare, error) {
	if nodeID < 1 || nodeID > 255 {
		return nil, fmt.Errorf("invalid node ID %d", nodeID)
	}
	if len(payload) != VerifiableDecryptionShareBytes {
		return nil, fmt.Errorf("invalid decryption share payload length: got %d, want %d", len(payload), VerifiableDecryptionShareBytes)
	}
	out := &VerifiableDecryptionShare{NodeID: nodeID}
	for j := 0; j < MPCRepetitions; j++ {
		copy(out.Shares[j][:], payload[j*AESKeySize:(j+1)*AESKeySize])
	}
	return out, nil
}

// MarshalBinary encodes NodeID (4B) + fixed 896B share payload (900B total).
func (s *VerifiableDecryptionShare) MarshalBinary() []byte {
	out := make([]byte, 4+VerifiableDecryptionShareBytes)
	binary.BigEndian.PutUint32(out[0:4], uint32(s.NodeID))
	payload := s.MarshalSharePayload()
	copy(out[4:], payload[:])
	return out
}

// UnmarshalVerifiableDecryptionShare decodes a 900-byte self-contained decryption share.
func UnmarshalVerifiableDecryptionShare(data []byte) (*VerifiableDecryptionShare, error) {
	if len(data) != 4+VerifiableDecryptionShareBytes {
		return nil, fmt.Errorf("invalid verifiable decryption share length: got %d, want %d", len(data), 4+VerifiableDecryptionShareBytes)
	}
	nodeID := int(binary.BigEndian.Uint32(data[0:4]))
	return UnmarshalSharePayload(nodeID, data[4:])
}

const rainRepProofBytes = (rainRounds-1)*32 + 32 + rainRounds*32

// MaxVerifiableEnvelopeBytes returns the maximum canonical serialized byte length
// of a VerifiableEnvelope for a (threshold, total) committee (all repetitions having
// HiddenParty != 0).
func MaxVerifiableEnvelopeBytes(threshold, total int) int {
	if threshold < 1 || total < threshold || total > 255 {
		return 0
	}
	perRep := 1 + MPCLogParties*MPCSeedSize + AESKeySize*threshold + rainRepProofBytes + total*VerifiableNodePackageBytes
	return 1 + 32 + 32 + 32 + MPCRepetitions*MPCCommitSize + MPCRepetitions*perRep
}

// ProofBytes returns the exact canonical serialized byte length of the proof envelope.
func (e *VerifiableEnvelope) ProofBytes() int {
	total := 1 + 32 + 32 + 32 + MPCRepetitions*MPCCommitSize
	for j := range e.RepProofs {
		total += 1 + MPCLogParties*MPCSeedSize + len(e.RepProofs[j].DeltaPoly) + rainRepProofBytes + len(e.RepProofs[j].UnopenedPackages)*VerifiableNodePackageBytes
	}
	return total
}

// MarshalBinary produces the canonical compact binary encoding of VerifiableEnvelope.
func (e *VerifiableEnvelope) MarshalBinary() ([]byte, error) {
	if e == nil {
		return nil, errors.New("nil verifiable envelope")
	}

	out := make([]byte, e.ProofBytes())
	off := 0
	out[off] = VerifiableEnvelopeVersion
	off++
	copy(out[off:off+32], e.CommitteeID[:])
	off += 32
	copy(out[off:off+32], e.CiphertextHash[:])
	off += 32
	copy(out[off:off+32], e.KeyTag[:])
	off += 32

	for j := 0; j < MPCRepetitions; j++ {
		copy(out[off:off+MPCCommitSize], e.RepHashes[j][:])
		off += MPCCommitSize
	}

	for j := 0; j < MPCRepetitions; j++ {
		rp := &e.RepProofs[j]
		if rp.HiddenParty >= MPCParties {
			return nil, fmt.Errorf("rep %d invalid hidden party %d", j, rp.HiddenParty)
		}
		out[off] = rp.HiddenParty
		off++
		for l := 0; l < MPCLogParties; l++ {
			copy(out[off:off+MPCSeedSize], rp.SeedOpening[l][:])
			off += MPCSeedSize
		}
		if rp.HiddenParty == 0 {
			if len(rp.DeltaPoly) != 0 {
				return nil, fmt.Errorf("rep %d unexpected deltaPoly when hidden party is 0", j)
			}
		} else {
			if len(rp.DeltaPoly) == 0 {
				return nil, fmt.Errorf("rep %d missing deltaPoly", j)
			}
			copy(out[off:off+len(rp.DeltaPoly)], rp.DeltaPoly)
			off += len(rp.DeltaPoly)
		}
		for r := 0; r < rainRounds-1; r++ {
			copy(out[off:off+32], rp.DeltaZ[r][:])
			off += 32
		}
		copy(out[off:off+32], rp.DeltaC[:])
		off += 32
		for r := 0; r < rainRounds; r++ {
			copy(out[off:off+32], rp.Alpha[r][:])
			off += 32
		}
		for i := range rp.UnopenedPackages {
			pkg := &rp.UnopenedPackages[i]
			copy(out[off:off+mlkem768.CiphertextSize], pkg.KEMCT[:])
			off += mlkem768.CiphertextSize
			copy(out[off:off+AESKeySize], pkg.MaskedShare[:])
			off += AESKeySize
			copy(out[off:off+MPCCommitSize], pkg.Commit[:])
			off += MPCCommitSize
		}
	}

	if off != len(out) {
		return nil, fmt.Errorf("internal marshal length mismatch: wrote %d, allocated %d", off, len(out))
	}
	return out, nil
}

// UnmarshalVerifiableEnvelope strictly decodes a canonical binary VerifiableEnvelope for a (threshold, total) committee.
func UnmarshalVerifiableEnvelope(data []byte, threshold, total int) (*VerifiableEnvelope, error) {
	if threshold < 1 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid committee parameters (%d, %d)", threshold, total)
	}
	const fixedHeader = 1 + 32 + 32 + 32
	if len(data) < fixedHeader+MPCRepetitions*MPCCommitSize {
		return nil, fmt.Errorf("verifiable envelope too short: got %d bytes", len(data))
	}

	off := 0
	if data[off] != VerifiableEnvelopeVersion {
		return nil, fmt.Errorf("unsupported verifiable envelope version %d", data[off])
	}
	off++

	env := &VerifiableEnvelope{}
	copy(env.CommitteeID[:], data[off:off+32])
	off += 32
	copy(env.CiphertextHash[:], data[off:off+32])
	off += 32
	copy(env.KeyTag[:], data[off:off+32])
	off += 32

	for j := 0; j < MPCRepetitions; j++ {
		copy(env.RepHashes[j][:], data[off:off+MPCCommitSize])
		off += MPCCommitSize
	}

	polyLen := AESKeySize * threshold
	pkgsBytes := total * VerifiableNodePackageBytes
	for j := 0; j < MPCRepetitions; j++ {
		if len(data)-off < 1+MPCLogParties*MPCSeedSize {
			return nil, fmt.Errorf("rep %d truncated seed opening", j)
		}
		rp := &env.RepProofs[j]
		rp.HiddenParty = data[off]
		off++
		if rp.HiddenParty >= MPCParties {
			return nil, fmt.Errorf("rep %d invalid hidden party %d", j, rp.HiddenParty)
		}
		for l := 0; l < MPCLogParties; l++ {
			copy(rp.SeedOpening[l][:], data[off:off+MPCSeedSize])
			off += MPCSeedSize
		}
		if rp.HiddenParty != 0 {
			if len(data)-off < polyLen {
				return nil, fmt.Errorf("rep %d truncated deltaPoly", j)
			}
			rp.DeltaPoly = make([]byte, polyLen)
			copy(rp.DeltaPoly, data[off:off+polyLen])
			off += polyLen
		}
		if len(data)-off < rainRepProofBytes {
			return nil, fmt.Errorf("rep %d truncated Rain proof fields", j)
		}
		for r := 0; r < rainRounds-1; r++ {
			copy(rp.DeltaZ[r][:], data[off:off+32])
			off += 32
		}
		copy(rp.DeltaC[:], data[off:off+32])
		off += 32
		for r := 0; r < rainRounds; r++ {
			copy(rp.Alpha[r][:], data[off:off+32])
			off += 32
		}
		if len(data)-off < pkgsBytes {
			return nil, fmt.Errorf("rep %d truncated unopened packages", j)
		}
		rp.UnopenedPackages = make([]VerifiableNodePackage, total)
		for i := 0; i < total; i++ {
			pkg := &rp.UnopenedPackages[i]
			copy(pkg.KEMCT[:], data[off:off+mlkem768.CiphertextSize])
			off += mlkem768.CiphertextSize
			copy(pkg.MaskedShare[:], data[off:off+AESKeySize])
			off += AESKeySize
			copy(pkg.Commit[:], data[off:off+MPCCommitSize])
			off += MPCCommitSize
		}
	}

	if off != len(data) {
		return nil, fmt.Errorf("unexpected trailing bytes in verifiable envelope: %d extra", len(data)-off)
	}
	return env, nil
}

// EnvelopeHash returns SHA3-256 of the canonical serialized VerifiableEnvelope,
// matching the 32-byte sidecarHash carried inside the V2 Envelope transaction.
func (e *VerifiableEnvelope) EnvelopeHash() ([32]byte, error) {
	raw, err := e.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	return sha3.Sum256(raw), nil
}

func computeVerifiableShareMask(committeeID [32]byte, txCtx EnvelopeContext, ciphertextHash [32]byte, rep, party, nodeID int, ss []byte) [AESKeySize]byte {
	var mask [AESKeySize]byte
	ctxBytes := txCtx.Bytes()
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(rep))
	binary.BigEndian.PutUint32(buf[4:8], uint32(party))
	binary.BigEndian.PutUint32(buf[8:12], uint32(nodeID))
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-share-mask-v3"))
	_, _ = xof.Write(committeeID[:])
	_, _ = xof.Write(ctxBytes[:])
	_, _ = xof.Write(ciphertextHash[:])
	_, _ = xof.Write(buf[:])
	_, _ = xof.Write(ss)
	_, _ = xof.Read(mask[:])
	return mask
}

func computeMPCShareCommit(committeeID [32]byte, txCtx EnvelopeContext, ciphertextHash [32]byte, rep, party, nodeID int, share []byte) [MPCCommitSize]byte {
	h := sha3.New384()
	ctxBytes := txCtx.Bytes()
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(rep))
	binary.BigEndian.PutUint32(buf[4:8], uint32(party))
	binary.BigEndian.PutUint32(buf[8:12], uint32(nodeID))
	h.Write([]byte("pqtpke-mpc-com-v3"))
	h.Write(committeeID[:])
	h.Write(ctxBytes[:])
	h.Write(ciphertextHash[:])
	h.Write(buf[:])
	h.Write(share)
	var out [MPCCommitSize]byte
	h.Sum(out[:0])
	return out
}

func computeVerifiableKeyAAD(committeeID [32]byte, txCtx EnvelopeContext, keyTag [32]byte) [MPCCommitSize]byte {
	h := sha3.New384()
	ctxBytes := txCtx.Bytes()
	h.Write([]byte("pqtpke-key-aad-v3"))
	h.Write(committeeID[:])
	h.Write(ctxBytes[:])
	h.Write(keyTag[:])
	var out [MPCCommitSize]byte
	h.Sum(out[:0])
	return out
}

func expandSeedTreeNode(seed [MPCSeedSize]byte, nodeIdx int) ([MPCSeedSize]byte, [MPCSeedSize]byte) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(nodeIdx))
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-seed-tree-v2"))
	_, _ = xof.Write(buf[:])
	_, _ = xof.Write(seed[:])
	var raw [2 * MPCSeedSize]byte
	_, _ = xof.Read(raw[:])
	var left, right [MPCSeedSize]byte
	copy(left[:], raw[:MPCSeedSize])
	copy(right[:], raw[MPCSeedSize:])
	return left, right
}

func buildSeedTree(root [MPCSeedSize]byte) [2 * MPCParties][MPCSeedSize]byte {
	var tree [2 * MPCParties][MPCSeedSize]byte
	tree[1] = root
	for idx := 1; idx < MPCParties; idx++ {
		left, right := expandSeedTreeNode(tree[idx], idx)
		tree[2*idx] = left
		tree[2*idx+1] = right
	}
	return tree
}

func openSeedTree(tree *[2 * MPCParties][MPCSeedSize]byte, hiddenParty int) [MPCLogParties][MPCSeedSize]byte {
	var opening [MPCLogParties][MPCSeedSize]byte
	curr := MPCParties + hiddenParty
	for level := 0; level < MPCLogParties; level++ {
		opening[level] = tree[curr^1]
		curr >>= 1
	}
	return opening
}

func reconstructSeedTree(opening *[MPCLogParties][MPCSeedSize]byte, hiddenParty int) ([MPCParties][MPCSeedSize]byte, [MPCParties]bool) {
	var tree [2 * MPCParties][MPCSeedSize]byte
	var known [2 * MPCParties]bool

	curr := MPCParties + hiddenParty
	for level := 0; level < MPCLogParties; level++ {
		sib := curr ^ 1
		tree[sib] = opening[level]
		known[sib] = true
		curr >>= 1
	}

	for idx := 1; idx < MPCParties; idx++ {
		if known[idx] {
			left, right := expandSeedTreeNode(tree[idx], idx)
			tree[2*idx] = left
			tree[2*idx+1] = right
			known[2*idx] = true
			known[2*idx+1] = true
		}
	}

	var partySeeds [MPCParties][MPCSeedSize]byte
	var partyKnown [MPCParties]bool
	for p := 0; p < MPCParties; p++ {
		partySeeds[p] = tree[MPCParties+p]
		partyKnown[p] = known[MPCParties+p]
	}
	return partySeeds, partyKnown
}

type partyRainTape struct {
	randZ [rainRounds - 1]gf256Elem
	randA [rainRounds]gf256Elem
	randC gf256Elem
}

func derivePartyTape(rep, party, threshold, total int, seed [MPCSeedSize]byte) (randPoly []byte, kemSeeds [][mlkem768.EncapsulationSeedSize]byte, rain partyRainTape) {
	polyLen := AESKeySize * threshold
	rainBytes := (rainRounds-1)*32 + rainRounds*32 + 32
	totalBytes := polyLen + total*mlkem768.EncapsulationSeedSize + rainBytes
	buf := make([]byte, totalBytes)

	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(rep))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(party))

	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-party-v3"))
	_, _ = xof.Write(hdr[:])
	_, _ = xof.Write(seed[:])
	_, _ = xof.Read(buf)

	randPoly = buf[:polyLen]
	off := polyLen

	kemSeeds = make([][mlkem768.EncapsulationSeedSize]byte, total)
	for i := 0; i < total; i++ {
		copy(kemSeeds[i][:], buf[off:off+mlkem768.EncapsulationSeedSize])
		off += mlkem768.EncapsulationSeedSize
	}
	for r := 0; r < rainRounds-1; r++ {
		rain.randZ[r] = gf256FromSlice(buf[off : off+32])
		off += 32
	}
	for r := 0; r < rainRounds; r++ {
		rain.randA[r] = gf256FromSlice(buf[off : off+32])
		off += 32
	}
	rain.randC = gf256FromSlice(buf[off : off+32])
	return randPoly, kemSeeds, rain
}

func extractKeyShare(coeffs []byte, threshold int) gf256Elem {
	var raw [32]byte
	for b := 0; b < AESKeySize; b++ {
		raw[b] = coeffs[b*threshold]
	}
	return gf256FromBytes(raw)
}

func evalShamirPoly(coeffs []byte, threshold int, x byte) []byte {
	out := make([]byte, AESKeySize)
	for b := 0; b < AESKeySize; b++ {
		base := b * threshold
		val := byte(0)
		for d := threshold - 1; d >= 0; d-- {
			val = gfAdd(gfMul(val, x), coeffs[base+d])
		}
		out[b] = val
	}
	return out
}

func newRepHasher(committeeID [32]byte, rep int) hash.Hash {
	h := sha3.New384()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(rep))
	h.Write([]byte("pqtpke-mpc-rep-v3"))
	h.Write(committeeID[:])
	h.Write(buf[:])
	return h
}

func newRound2RepHasher(committeeID [32]byte, rep int) hash.Hash {
	h := sha3.New384()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(rep))
	h.Write([]byte("pqtpke-mpc-r2-v3"))
	h.Write(committeeID[:])
	h.Write(buf[:])
	return h
}

func writePartyPackagesHash(h hash.Hash, pkgs []VerifiableNodePackage) {
	for i := range pkgs {
		h.Write(pkgs[i].KEMCT[:])
		h.Write(pkgs[i].MaskedShare[:])
		h.Write(pkgs[i].Commit[:])
	}
}

func writeRainDeltasHash(h hash.Hash, deltaZ *[rainRounds - 1][32]byte, deltaC *[32]byte) {
	for r := 0; r < rainRounds-1; r++ {
		h.Write(deltaZ[r][:])
	}
	h.Write(deltaC[:])
}

func computePartyRainRound2(
	party int,
	kp gf256Elem,
	yElem gf256Elem,
	ctxSalt gf256Elem,
	tape *partyRainTape,
	deltaZ *[rainRounds - 1]gf256Elem,
	deltaC gf256Elem,
	eps *[rainRounds]gf256Elem,
	epsSum gf256Elem,
	alpha *[rainRounds]gf256Elem,
) (alphaP [rainRounds]gf256Elem, vp gf256Elem) {
	var zp [rainRounds]gf256Elem
	for r := 0; r < rainRounds-1; r++ {
		zp[r] = tape.randZ[r]
		if party == 0 {
			zp[r] = gf256Add(zp[r], deltaZ[r])
		}
	}
	zp[rainRounds-1] = kp
	if party == 0 {
		zp[rainRounds-1] = gf256Add(zp[rainRounds-1], yElem)
	}

	var xp [rainRounds]gf256Elem
	xp[0] = kp
	if party == 0 {
		xp[0] = gf256Add(xp[0], gf256Add(rainRC[0], ctxSalt))
	}
	for r := 1; r < rainRounds; r++ {
		xp[r] = gf256Add(rainMatVec(&rainMatrices[r-1], zp[r-1]), kp)
		if party == 0 {
			xp[r] = gf256Add(xp[r], rainRC[r])
		}
	}

	vp = tape.randC
	if party == 0 {
		vp = gf256Add(vp, deltaC)
		vp = gf256Add(vp, epsSum)
	}
	for r := 0; r < rainRounds; r++ {
		alphaP[r] = gf256Add(gf256Mul(eps[r], xp[r]), tape.randA[r])
		vp = gf256Add(vp, gf256Mul(alpha[r], zp[r]))
	}
	return alphaP, vp
}

func parallelRepsAbortable(aborted *atomic.Bool, fn func(j int) error) error {
	workers := runtime.NumCPU()
	if workers > MPCRepetitions {
		workers = MPCRepetitions
	}
	repCh := make(chan int, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		repCh <- j
	}
	close(repCh)

	var firstErr error
	var errMu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range repCh {
				if aborted != nil && aborted.Load() {
					return
				}
				if err := fn(j); err != nil {
					if aborted != nil {
						aborted.Store(true)
					}
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func deriveRainChallenges(committeeID [32]byte, txCtx EnvelopeContext, ciphertextHash [32]byte, keyTag [32]byte, repHashes *[MPCRepetitions][MPCCommitSize]byte) ([MPCCommitSize]byte, [MPCRepetitions][rainRounds]gf256Elem) {
	ctxBytes := txCtx.Bytes()
	h := sha3.New384()
	h.Write([]byte("pqtpke-rain-ch1-v3"))
	h.Write(committeeID[:])
	h.Write(ctxBytes[:])
	h.Write(ciphertextHash[:])
	h.Write(keyTag[:])
	for j := 0; j < MPCRepetitions; j++ {
		h.Write(repHashes[j][:])
	}
	var h1 [MPCCommitSize]byte
	h.Sum(h1[:0])

	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-rain-eps-v3"))
	_, _ = xof.Write(h1[:])
	var eps [MPCRepetitions][rainRounds]gf256Elem
	var raw [32]byte
	for j := 0; j < MPCRepetitions; j++ {
		for r := 0; r < rainRounds; r++ {
			_, _ = xof.Read(raw[:])
			eps[j][r] = gf256FromBytes(raw)
		}
	}
	return h1, eps
}

func deriveFSChallenges(h1 [MPCCommitSize]byte, alphas *[MPCRepetitions][rainRounds][32]byte, round2Hashes *[MPCRepetitions][MPCCommitSize]byte) [MPCRepetitions]uint8 {
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-mpcith-fs-v3"))
	_, _ = xof.Write(h1[:])
	for j := 0; j < MPCRepetitions; j++ {
		for r := 0; r < rainRounds; r++ {
			_, _ = xof.Write(alphas[j][r][:])
		}
		_, _ = xof.Write(round2Hashes[j][:])
	}
	var raw [MPCRepetitions]byte
	_, _ = xof.Read(raw[:])
	var ch [MPCRepetitions]uint8
	for j := 0; j < MPCRepetitions; j++ {
		ch[j] = raw[j] & (MPCParties - 1)
	}
	return ch
}

func unpackCommitteeKEMKeys(committee *CommitteePublicKey) ([]mlkem768.PublicKey, error) {
	if committee == nil {
		return nil, errors.New("nil committee public key")
	}
	pks := make([]mlkem768.PublicKey, committee.Total)
	for i, nodePub := range committee.Nodes {
		if err := pks[i].Unpack(nodePub.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM-768 public key for node %d: %w", nodePub.ID, err)
		}
	}
	return pks, nil
}

func sealPartyPackage(pk *mlkem768.PublicKey, committeeID [32]byte, txCtx EnvelopeContext, ciphertextHash [32]byte, rep, party, nodeID int, share, kemSeed []byte) VerifiableNodePackage {
	var pkg VerifiableNodePackage
	var ss [mlkem768.SharedKeySize]byte
	pk.EncapsulateTo(pkg.KEMCT[:], ss[:], kemSeed)

	mask := computeVerifiableShareMask(committeeID, txCtx, ciphertextHash, rep, party, nodeID, ss[:])
	for b := 0; b < AESKeySize; b++ {
		pkg.MaskedShare[b] = share[b] ^ mask[b]
	}
	pkg.Commit = computeMPCShareCommit(committeeID, txCtx, ciphertextHash, rep, party, nodeID, share)
	return pkg
}

func unmaskVerifiableNodePackage(kemSK *mlkem768.PrivateKey, committeeID [32]byte, txCtx EnvelopeContext, ciphertextHash [32]byte, rep, party, nodeID int, pkg *VerifiableNodePackage) ([AESKeySize]byte, bool) {
	var ss [mlkem768.SharedKeySize]byte
	kemSK.DecapsulateTo(ss[:], pkg.KEMCT[:])
	mask := computeVerifiableShareMask(committeeID, txCtx, ciphertextHash, rep, party, nodeID, ss[:])
	var share [AESKeySize]byte
	for b := 0; b < AESKeySize; b++ {
		share[b] = pkg.MaskedShare[b] ^ mask[b]
	}
	expectedCom := computeMPCShareCommit(committeeID, txCtx, ciphertextHash, rep, party, nodeID, share[:])
	if subtle.ConstantTimeCompare(expectedCom[:], pkg.Commit[:]) != 1 {
		var zero [AESKeySize]byte
		return zero, false
	}
	return share, true
}

// EncryptVerifiable encrypts plaintext with AES-256-GCM bound to txCtx and produces a 168-bit+
// MPCitH-VE proof (ML-KEM-768, N=64, tau=28, 24B seeds, SHA3-384, Rain-8 cross-rep key binding).
// It returns the proof-only VerifiableEnvelope (for the off-chain PQSidecar) together with the
// AES-256-GCM nonce and ciphertext (for inline embedding in the on-chain V2 Envelope tx).
func EncryptVerifiable(committee *CommitteePublicKey, txCtx EnvelopeContext, plaintext []byte) (*VerifiableEnvelope, [12]byte, []byte, error) {
	var zeroNonce [12]byte
	pks, err := unpackCommitteeKEMKeys(committee)
	if err != nil {
		return nil, zeroNonce, nil, err
	}
	if len(plaintext)+16 > MaxVerifiableCiphertextBytes {
		return nil, zeroNonce, nil, fmt.Errorf("plaintext too large: %d bytes", len(plaintext))
	}

	committeeID := committee.KEMCommitteeID()

	var (
		seedKey [AESKeySize]byte
		xs, zs  [rainRounds]gf256Elem
		keyTag  [32]byte
	)
	for {
		if _, err := io.ReadFull(rand.Reader, seedKey[:]); err != nil {
			return nil, zeroNonce, nil, err
		}
		var ok bool
		xs, zs, keyTag, ok = rainEvalWitness(seedKey, committeeID, txCtx)
		if ok {
			break
		}
	}
	defer func() {
		for i := range seedKey {
			seedKey[i] = 0
		}
		for r := range xs {
			xs[r] = gf256Elem{}
			zs[r] = gf256Elem{}
		}
	}()

	gcmKey := deriveRainGCMKey(seedKey)
	defer func() {
		for i := range gcmKey {
			gcmKey[i] = 0
		}
	}()

	polyLen := AESKeySize * committee.Threshold
	coeffs := make([]byte, polyLen)
	defer func() {
		for i := range coeffs {
			coeffs[i] = 0
		}
	}()
	for b := 0; b < AESKeySize; b++ {
		coeffs[b*committee.Threshold] = seedKey[b]
		if _, err := io.ReadFull(rand.Reader, coeffs[b*committee.Threshold+1:(b+1)*committee.Threshold]); err != nil {
			return nil, zeroNonce, nil, err
		}
	}

	aad := computeVerifiableKeyAAD(committeeID, txCtx, keyTag)

	block, err := aes.NewCipher(gcmKey[:])
	if err != nil {
		return nil, zeroNonce, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, zeroNonce, nil, err
	}

	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, zeroNonce, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce[:], plaintext, aad[:])
	ctHash := ComputeCiphertextHash(nonce, ciphertext)

	type repState struct {
		tree        [2 * MPCParties][MPCSeedSize]byte
		deltaPoly   []byte
		deltaZ      [rainRounds - 1]gf256Elem
		deltaZBytes [rainRounds - 1][32]byte
		deltaC      gf256Elem
		deltaCBytes [32]byte
		aTotal      [rainRounds]gf256Elem
		kShares     [MPCParties]gf256Elem
		rainTapes   [MPCParties]partyRainTape
		pkgs        [][]VerifiableNodePackage
		hash        [MPCCommitSize]byte
	}

	states := make([]repState, MPCRepetitions)
	rootSeeds := make([][MPCSeedSize]byte, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		if _, err := io.ReadFull(rand.Reader, rootSeeds[j][:]); err != nil {
			return nil, zeroNonce, nil, err
		}
	}

	// Round 1: build Shamir + ML-KEM packages and Rain-8 witness corrections.
	_ = parallelRepsAbortable(nil, func(j int) error {
		tree := buildSeedTree(rootSeeds[j])
		randPolys := make([][]byte, MPCParties)
		kemSeeds := make([][][mlkem768.EncapsulationSeedSize]byte, MPCParties)
		var rainTapes [MPCParties]partyRainTape

		deltaPoly := make([]byte, polyLen)
		copy(deltaPoly, coeffs)
		var (
			deltaZ [rainRounds - 1]gf256Elem
			aTotal [rainRounds]gf256Elem
			cSum   gf256Elem
		)
		for r := 0; r < rainRounds-1; r++ {
			deltaZ[r] = zs[r]
		}
		for p := 0; p < MPCParties; p++ {
			randPolys[p], kemSeeds[p], rainTapes[p] = derivePartyTape(j, p, committee.Threshold, committee.Total, tree[MPCParties+p])
			for k := 0; k < polyLen; k++ {
				deltaPoly[k] ^= randPolys[p][k]
			}
			for r := 0; r < rainRounds-1; r++ {
				deltaZ[r] = gf256Add(deltaZ[r], rainTapes[p].randZ[r])
			}
			for r := 0; r < rainRounds; r++ {
				aTotal[r] = gf256Add(aTotal[r], rainTapes[p].randA[r])
			}
			cSum = gf256Add(cSum, rainTapes[p].randC)
		}

		var cTrue gf256Elem
		for r := 0; r < rainRounds; r++ {
			cTrue = gf256Add(cTrue, gf256Mul(aTotal[r], zs[r]))
		}
		deltaC := gf256Add(cTrue, cSum)

		var deltaZBytes [rainRounds - 1][32]byte
		for r := 0; r < rainRounds-1; r++ {
			deltaZBytes[r] = gf256ToBytes(deltaZ[r])
		}
		deltaCBytes := gf256ToBytes(deltaC)

		pkgs := make([][]VerifiableNodePackage, MPCParties)
		var kShares [MPCParties]gf256Elem
		h := newRepHasher(committeeID, j)
		for p := 0; p < MPCParties; p++ {
			effPoly := randPolys[p]
			if p == 0 {
				effPoly = make([]byte, polyLen)
				for k := 0; k < polyLen; k++ {
					effPoly[k] = randPolys[0][k] ^ deltaPoly[k]
				}
			}
			kShares[p] = extractKeyShare(effPoly, committee.Threshold)
			pkgs[p] = make([]VerifiableNodePackage, committee.Total)
			for i, nodePub := range committee.Nodes {
				sh := evalShamirPoly(effPoly, committee.Threshold, byte(nodePub.ID))
				pkgs[p][i] = sealPartyPackage(&pks[i], committeeID, txCtx, ctHash, j, p, nodePub.ID, sh, kemSeeds[p][i][:])
			}
			writePartyPackagesHash(h, pkgs[p])
		}
		writeRainDeltasHash(h, &deltaZBytes, &deltaCBytes)

		var repHash [MPCCommitSize]byte
		h.Sum(repHash[:0])
		states[j] = repState{
			tree:        tree,
			deltaPoly:   deltaPoly,
			deltaZ:      deltaZ,
			deltaZBytes: deltaZBytes,
			deltaC:      deltaC,
			deltaCBytes: deltaCBytes,
			aTotal:      aTotal,
			kShares:     kShares,
			rainTapes:   rainTapes,
			pkgs:        pkgs,
			hash:        repHash,
		}
		return nil
	})

	env := &VerifiableEnvelope{
		CommitteeID:    committeeID,
		CiphertextHash: ctHash,
		KeyTag:         keyTag,
	}
	for j := 0; j < MPCRepetitions; j++ {
		env.RepHashes[j] = states[j].hash
	}

	// Challenge 1: derive global Rain-8 batching challenges across all repetitions.
	h1, eps := deriveRainChallenges(committeeID, txCtx, ctHash, keyTag, &env.RepHashes)

	// Round 2: compute masked inputs alpha_r and per-party Baum-Nof check shares.
	ctxSalt := rainContextSalt(committeeID, txCtx)
	yElem := gf256FromBytes(keyTag)
	var (
		alphas       [MPCRepetitions][rainRounds][32]byte
		round2Hashes [MPCRepetitions][MPCCommitSize]byte
	)
	_ = parallelRepsAbortable(nil, func(j int) error {
		st := &states[j]
		var (
			alphaElems [rainRounds]gf256Elem
			epsSum     gf256Elem
		)
		for r := 0; r < rainRounds; r++ {
			alphaElems[r] = gf256Add(gf256Mul(eps[j][r], xs[r]), st.aTotal[r])
			alphas[j][r] = gf256ToBytes(alphaElems[r])
			epsSum = gf256Add(epsSum, eps[j][r])
		}

		h2j := newRound2RepHasher(committeeID, j)
		for p := 0; p < MPCParties; p++ {
			alphaP, vp := computePartyRainRound2(p, st.kShares[p], yElem, ctxSalt, &st.rainTapes[p], &st.deltaZ, st.deltaC, &eps[j], epsSum, &alphaElems)
			for r := 0; r < rainRounds; r++ {
				b := gf256ToBytes(alphaP[r])
				h2j.Write(b[:])
			}
			vb := gf256ToBytes(vp)
			h2j.Write(vb[:])
		}
		h2j.Sum(round2Hashes[j][:0])
		return nil
	})

	// Challenge 2: derive 28 hidden parties from Round 1 + Round 2 commitments.
	challenges := deriveFSChallenges(h1, &alphas, &round2Hashes)

	for j := 0; j < MPCRepetitions; j++ {
		hidden := int(challenges[j])
		rp := VerifiableRepProof{
			HiddenParty:      uint8(hidden),
			SeedOpening:      openSeedTree(&states[j].tree, hidden),
			DeltaZ:           states[j].deltaZBytes,
			DeltaC:           states[j].deltaCBytes,
			Alpha:            alphas[j],
			UnopenedPackages: states[j].pkgs[hidden],
		}
		if hidden != 0 {
			rp.DeltaPoly = states[j].deltaPoly
		}
		env.RepProofs[j] = rp
	}

	return env, nonce, ciphertext, nil
}

// VerifyEnvelopeProof verifies the 168-bit MPCitH-VE + Rain-8 proof without any secret keys.
func VerifyEnvelopeProof(committee *CommitteePublicKey, txCtx EnvelopeContext, env *VerifiableEnvelope) (*VerifiedEnvelopeCache, error) {
	if committee == nil || env == nil {
		return nil, errors.New("nil committee or verifiable envelope")
	}
	if committee.KEMCommitteeID() != env.CommitteeID {
		return nil, errors.New("committee ID mismatch")
	}
	pks, err := unpackCommitteeKEMKeys(committee)
	if err != nil {
		return nil, err
	}

	polyLen := AESKeySize * committee.Threshold
	for j := 0; j < MPCRepetitions; j++ {
		rp := &env.RepProofs[j]
		if int(rp.HiddenParty) >= MPCParties {
			return nil, fmt.Errorf("rep %d invalid hidden party %d", j, rp.HiddenParty)
		}
		if rp.HiddenParty == 0 {
			if len(rp.DeltaPoly) != 0 {
				return nil, fmt.Errorf("rep %d unexpected deltaPoly when hidden party is 0", j)
			}
		} else if len(rp.DeltaPoly) != polyLen {
			return nil, fmt.Errorf("rep %d invalid deltaPoly length: got %d, want %d", j, len(rp.DeltaPoly), polyLen)
		}
		if len(rp.UnopenedPackages) != committee.Total {
			return nil, fmt.Errorf("rep %d invalid unopened package count: got %d, want %d", j, len(rp.UnopenedPackages), committee.Total)
		}
	}

	h1, eps := deriveRainChallenges(env.CommitteeID, txCtx, env.CiphertextHash, env.KeyTag, &env.RepHashes)
	ctxSalt := rainContextSalt(env.CommitteeID, txCtx)
	yElem := gf256FromBytes(env.KeyTag)

	var (
		openedXORs   [MPCRepetitions][][AESKeySize]byte
		alphas       [MPCRepetitions][rainRounds][32]byte
		round2Hashes [MPCRepetitions][MPCCommitSize]byte
	)
	for j := 0; j < MPCRepetitions; j++ {
		openedXORs[j] = make([][AESKeySize]byte, committee.Total)
		alphas[j] = env.RepProofs[j].Alpha
	}

	var aborted atomic.Bool
	if err := parallelRepsAbortable(&aborted, func(j int) error {
		rp := &env.RepProofs[j]
		hidden := int(rp.HiddenParty)
		partySeeds, partyKnown := reconstructSeedTree(&rp.SeedOpening, hidden)
		h := newRepHasher(env.CommitteeID, j)
		partyPkgs := make([]VerifiableNodePackage, committee.Total)

		var (
			deltaZ     [rainRounds - 1]gf256Elem
			alphaElems [rainRounds]gf256Elem
			epsSum     gf256Elem
		)
		for r := 0; r < rainRounds-1; r++ {
			deltaZ[r] = gf256FromBytes(rp.DeltaZ[r])
		}
		deltaC := gf256FromBytes(rp.DeltaC)
		for r := 0; r < rainRounds; r++ {
			alphaElems[r] = gf256FromBytes(rp.Alpha[r])
			epsSum = gf256Add(epsSum, eps[j][r])
		}

		var (
			alphaShares    [MPCParties][rainRounds]gf256Elem
			vShares        [MPCParties]gf256Elem
			openedAlphaSum [rainRounds]gf256Elem
			openedVSum     gf256Elem
		)

		for p := 0; p < MPCParties; p++ {
			if aborted.Load() {
				return nil
			}
			if p == hidden {
				writePartyPackagesHash(h, rp.UnopenedPackages)
				continue
			}
			if !partyKnown[p] {
				return fmt.Errorf("rep %d missing party %d seed", j, p)
			}
			randPoly, kemSeeds, rainTape := derivePartyTape(j, p, committee.Threshold, committee.Total, partySeeds[p])
			effPoly := randPoly
			if p == 0 {
				effPoly = make([]byte, polyLen)
				for k := 0; k < polyLen; k++ {
					effPoly[k] = randPoly[k] ^ rp.DeltaPoly[k]
				}
			}
			for i, nodePub := range committee.Nodes {
				sh := evalShamirPoly(effPoly, committee.Threshold, byte(nodePub.ID))
				for b := 0; b < AESKeySize; b++ {
					openedXORs[j][i][b] ^= sh[b]
				}
				partyPkgs[i] = sealPartyPackage(&pks[i], env.CommitteeID, txCtx, env.CiphertextHash, j, p, nodePub.ID, sh, kemSeeds[i][:])
			}
			writePartyPackagesHash(h, partyPkgs)

			kp := extractKeyShare(effPoly, committee.Threshold)
			alphaP, vp := computePartyRainRound2(p, kp, yElem, ctxSalt, &rainTape, &deltaZ, deltaC, &eps[j], epsSum, &alphaElems)
			alphaShares[p] = alphaP
			vShares[p] = vp
			for r := 0; r < rainRounds; r++ {
				openedAlphaSum[r] = gf256Add(openedAlphaSum[r], alphaP[r])
			}
			openedVSum = gf256Add(openedVSum, vp)
		}
		if aborted.Load() {
			return nil
		}
		writeRainDeltasHash(h, &rp.DeltaZ, &rp.DeltaC)
		var computedHash [MPCCommitSize]byte
		h.Sum(computedHash[:0])
		if subtle.ConstantTimeCompare(computedHash[:], env.RepHashes[j][:]) != 1 {
			return fmt.Errorf("MPCitH-VE repetition %d hash mismatch", j)
		}

		// Reconstruct hidden party's Round 2 shares from sum(alpha_p) = alpha and sum(v_p) = 0.
		for r := 0; r < rainRounds; r++ {
			alphaShares[hidden][r] = gf256Add(alphaElems[r], openedAlphaSum[r])
		}
		vShares[hidden] = openedVSum

		h2j := newRound2RepHasher(env.CommitteeID, j)
		for p := 0; p < MPCParties; p++ {
			for r := 0; r < rainRounds; r++ {
				b := gf256ToBytes(alphaShares[p][r])
				h2j.Write(b[:])
			}
			vb := gf256ToBytes(vShares[p])
			h2j.Write(vb[:])
		}
		h2j.Sum(round2Hashes[j][:0])
		return nil
	}); err != nil {
		return nil, err
	}

	expectedChallenges := deriveFSChallenges(h1, &alphas, &round2Hashes)
	for j := 0; j < MPCRepetitions; j++ {
		if env.RepProofs[j].HiddenParty != expectedChallenges[j] {
			return nil, fmt.Errorf("MPCitH-VE Fiat-Shamir challenge mismatch at repetition %d", j)
		}
	}

	envHash, err := env.EnvelopeHash()
	if err != nil {
		return nil, err
	}
	return &VerifiedEnvelopeCache{
		EnvelopeHash: envHash,
		OpenedXORs:   openedXORs,
	}, nil
}

// PartialDecryptVerifiable decrypts a single committee node's unopened ML-KEM-768 packages across all repetitions,
// binding share masks and pre-broadcast commitment checks to (committeeID, txCtx, ciphertextHash, rep, party, nodeID).
func PartialDecryptVerifiable(kemSK *mlkem768.PrivateKey, nodeID int, committee *CommitteePublicKey, txCtx EnvelopeContext, env *VerifiableEnvelope) (*VerifiableDecryptionShare, error) {
	if kemSK == nil || committee == nil || env == nil {
		return nil, errors.New("nil private key, committee, or verifiable envelope")
	}
	if committee.KEMCommitteeID() != env.CommitteeID {
		return nil, errors.New("committee ID mismatch")
	}
	nodeIdx := -1
	for i, np := range committee.Nodes {
		if np.ID == nodeID {
			nodeIdx = i
			break
		}
	}
	if nodeIdx < 0 {
		return nil, fmt.Errorf("node %d not found in committee", nodeID)
	}
	out := &VerifiableDecryptionShare{NodeID: nodeID}
	for j := 0; j < MPCRepetitions; j++ {
		rp := &env.RepProofs[j]
		if nodeIdx >= len(rp.UnopenedPackages) {
			return nil, fmt.Errorf("rep %d missing package for node %d", j, nodeID)
		}
		share, ok := unmaskVerifiableNodePackage(kemSK, env.CommitteeID, txCtx, env.CiphertextHash, j, int(rp.HiddenParty), nodeID, &rp.UnopenedPackages[nodeIdx])
		if ok {
			out.Shares[j] = share
		}
	}
	return out, nil
}

func verifyRepShareCommitments(env *VerifiableEnvelope, txCtx EnvelopeContext, ds *VerifiableDecryptionShare, nodeIdx int) ([MPCRepetitions]bool, int, error) {
	var pass [MPCRepetitions]bool
	failCount := 0
	for j := 0; j < MPCRepetitions; j++ {
		rp := &env.RepProofs[j]
		if nodeIdx < 0 || nodeIdx >= len(rp.UnopenedPackages) {
			return pass, failCount, fmt.Errorf("pqtpke: rep %d missing package for node %d", j, ds.NodeID)
		}
		pkg := &rp.UnopenedPackages[nodeIdx]
		expectedCom := computeMPCShareCommit(env.CommitteeID, txCtx, env.CiphertextHash, j, int(rp.HiddenParty), ds.NodeID, ds.Shares[j][:])
		if subtle.ConstantTimeCompare(expectedCom[:], pkg.Commit[:]) == 1 {
			pass[j] = true
		} else {
			failCount++
		}
	}
	return pass, failCount, nil
}

// VerifyDecryptionShare verifies that a validator's VerifiableDecryptionShare matches
// the published MPC share commitments in env for at least half of all repetitions.
// Allowing up to MPCRepetitions/2 mismatched repetitions tolerates maliciously
// grinded single-repetition envelopes where an honest validator zeroes that rep's
// share, while rejecting fabricated garbage shares with overwhelming probability.
func VerifyDecryptionShare(committee *CommitteePublicKey, env *VerifiableEnvelope, txCtx EnvelopeContext, ds *VerifiableDecryptionShare) error {
	if committee == nil || env == nil || ds == nil {
		return errors.New("pqtpke: nil committee, envelope, or decryption share")
	}
	if env.CommitteeID != committee.KEMCommitteeID() {
		return errors.New("pqtpke: committee ID mismatch")
	}
	if len(env.RepProofs) != MPCRepetitions {
		return fmt.Errorf("pqtpke: invalid repetition count %d", len(env.RepProofs))
	}
	idx := -1
	for i, n := range committee.Nodes {
		if n.ID == ds.NodeID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("pqtpke: unknown committee nodeID %d", ds.NodeID)
	}

	_, failCount, err := verifyRepShareCommitments(env, txCtx, ds, idx)
	if err != nil {
		return err
	}
	if failCount > MPCRepetitions/2 {
		return fmt.Errorf("pqtpke: invalid decryption share from node %d: %d/%d commitments failed", ds.NodeID, failCount, MPCRepetitions)
	}
	return nil
}

func openVerifiableSeedKeyGCM(committeeID [32]byte, txCtx EnvelopeContext, keyTag [32]byte, nonce [12]byte, ciphertext []byte, seedKey [AESKeySize]byte) ([]byte, error) {
	gcmKey := deriveRainGCMKey(seedKey)
	defer func() {
		for i := range gcmKey {
			gcmKey[i] = 0
		}
	}()
	aad := computeVerifiableKeyAAD(committeeID, txCtx, keyTag)

	block, err := aes.NewCipher(gcmKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}
	return plaintext, nil
}

func checkShamirConsistency(shares []Share, threshold int) bool {
	if len(shares) <= threshold {
		return true
	}
	base := shares[:threshold]
	for k := threshold; k < len(shares); k++ {
		expected, err := InterpolateAt(base, threshold, shares[k].X)
		if err != nil || subtle.ConstantTimeCompare(expected, shares[k].Y) != 1 {
			return false
		}
	}
	return true
}

// AggregateDecryptWithCache recovers plaintext reusing pre-verified OpenedXORs (0ms re-verification),
// verifying each repetition's recovered seedKey against the Rain-8 KeyTag so any 5-of-7 honest subset
// deterministically recovers the unique true key (or deterministically returns ErrCiphertextAuthFailed).
func AggregateDecryptWithCache(committee *CommitteePublicKey, txCtx EnvelopeContext, env *VerifiableEnvelope, cache *VerifiedEnvelopeCache, nonce [12]byte, ciphertext []byte, resp []VerifiableDecryptionShare) ([]byte, []int, error) {
	if committee == nil || env == nil || cache == nil {
		return nil, nil, errors.New("nil committee, envelope, or cache")
	}
	if committee.Threshold < 1 || committee.Total < committee.Threshold || len(committee.Nodes) != committee.Total {
		return nil, nil, fmt.Errorf("invalid committee dimensions (threshold=%d, total=%d, nodes=%d)", committee.Threshold, committee.Total, len(committee.Nodes))
	}
	if env.CommitteeID != committee.KEMCommitteeID() {
		return nil, nil, errors.New("pqtpke: committee ID mismatch")
	}
	if cache.EnvelopeHash == ([32]byte{}) {
		return nil, nil, errors.New("pqtpke: empty cache envelope hash")
	}
	for j := 0; j < MPCRepetitions; j++ {
		if len(env.RepProofs[j].UnopenedPackages) != committee.Total {
			return nil, nil, fmt.Errorf("pqtpke: rep %d unopened package count %d != committee total %d", j, len(env.RepProofs[j].UnopenedPackages), committee.Total)
		}
		if len(cache.OpenedXORs[j]) != committee.Total {
			return nil, nil, fmt.Errorf("pqtpke: rep %d cached OpenedXORs count %d != committee total %d", j, len(cache.OpenedXORs[j]), committee.Total)
		}
	}
	if len(ciphertext) > MaxVerifiableCiphertextBytes {
		return nil, nil, fmt.Errorf("ciphertext too large: got %d, max %d", len(ciphertext), MaxVerifiableCiphertextBytes)
	}
	if ComputeCiphertextHash(nonce, ciphertext) != env.CiphertextHash {
		return nil, nil, ErrCiphertextHashMismatch
	}

	nodeIdxByID := make(map[int]int, committee.Total)
	for i, n := range committee.Nodes {
		nodeIdxByID[n.ID] = i
	}

	seen := make(map[int]bool, len(resp))
	var dedupResp []VerifiableDecryptionShare
	var rejected []int

	for _, ds := range resp {
		if seen[ds.NodeID] {
			continue
		}
		seen[ds.NodeID] = true
		if _, ok := nodeIdxByID[ds.NodeID]; !ok {
			rejected = append(rejected, ds.NodeID)
			continue
		}
		dedupResp = append(dedupResp, ds)
	}

	pass := make([][]bool, MPCRepetitions)
	for j := 0; j < MPCRepetitions; j++ {
		pass[j] = make([]bool, len(dedupResp))
	}
	for k := range dedupResp {
		ds := &dedupResp[k]
		idx := nodeIdxByID[ds.NodeID]
		repPass, failCount, err := verifyRepShareCommitments(env, txCtx, ds, idx)
		if err != nil {
			return nil, nil, err
		}
		for j := 0; j < MPCRepetitions; j++ {
			pass[j][k] = repPass[j]
		}
		if failCount > MPCRepetitions/2 {
			rejected = append(rejected, ds.NodeID)
		}
	}

	var lastErr error
	for j := 0; j < MPCRepetitions; j++ {
		var repShares []Share
		for k, ds := range dedupResp {
			if !pass[j][k] {
				continue
			}
			idx := nodeIdxByID[ds.NodeID]
			fullY := make([]byte, AESKeySize)
			for b := 0; b < AESKeySize; b++ {
				fullY[b] = ds.Shares[j][b] ^ cache.OpenedXORs[j][idx][b]
			}
			repShares = append(repShares, Share{X: byte(ds.NodeID), Y: fullY})
		}

		if len(repShares) < committee.Threshold {
			lastErr = fmt.Errorf("rep %d: only %d valid shares, need %d", j, len(repShares), committee.Threshold)
			continue
		}
		if !checkShamirConsistency(repShares, committee.Threshold) {
			lastErr = fmt.Errorf("rep %d: inconsistent Shamir polynomial across %d shares", j, len(repShares))
			continue
		}

		rawSeedKey, err := CombineShamir(repShares, committee.Threshold)
		if err != nil {
			lastErr = err
			continue
		}
		var seedKey [AESKeySize]byte
		copy(seedKey[:], rawSeedKey)

		// Verify Rain-8 key tag: skips any single-rep grinded bad repetition.
		gotTag, ok := rainEvalTag(seedKey, env.CommitteeID, txCtx)
		if !ok || subtle.ConstantTimeCompare(gotTag[:], env.KeyTag[:]) != 1 {
			lastErr = fmt.Errorf("rep %d: Rain-8 key tag mismatch", j)
			continue
		}

		// Unique true seedKey is locked by KeyTag: AES-GCM result is deterministic across all honest subsets.
		plaintext, err := openVerifiableSeedKeyGCM(env.CommitteeID, txCtx, env.KeyTag, nonce, ciphertext, seedKey)
		if err != nil {
			return nil, rejected, fmt.Errorf("%w: %v", ErrCiphertextAuthFailed, err)
		}
		return plaintext, rejected, nil
	}

	return nil, rejected, fmt.Errorf("decryption failed across all repetitions: %v", lastErr)
}

// AggregateDecryptVerifiable verifies the envelope ZK proof and decrypts in one call.
func AggregateDecryptVerifiable(committee *CommitteePublicKey, txCtx EnvelopeContext, env *VerifiableEnvelope, nonce [12]byte, ciphertext []byte, resp []VerifiableDecryptionShare) ([]byte, []int, error) {
	cache, err := VerifyEnvelopeProof(committee, txCtx, env)
	if err != nil {
		return nil, nil, fmt.Errorf("envelope ZK proof invalid: %w", err)
	}
	return AggregateDecryptWithCache(committee, txCtx, env, cache, nonce, ciphertext, resp)
}
