package pqtpke

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/sha3"
)

const (
	DefaultThreshold = 5
	DefaultTotal     = 7
	AESKeySize       = 32
	MasterSeedSize   = 32
	KEMPublicKeySize = mlkem768.PublicKeySize
)

// NodePublicKey holds one committee member's sequential 1-based ID and ML-KEM-768 public key.
type NodePublicKey struct {
	ID    int
	KEMPK [mlkem768.PublicKeySize]byte
}

// CommitteePublicKey holds the threshold parameters and validated ML-KEM-768 public keys
// of all committee members in ascending NodeID order (1..Total).
type CommitteePublicKey struct {
	Threshold int
	Total     int
	Nodes     []NodePublicKey
}

// DeriveKeypair deterministically derives an ML-KEM-768 keypair from a 32-byte master seed.
func DeriveKeypair(masterSeed [MasterSeedSize]byte) (*mlkem768.PublicKey, *mlkem768.PrivateKey) {
	var kemSeed [mlkem768.KeySeedSize]byte
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqc-tpke/mlkem768-seed"))
	_, _ = xof.Write(masterSeed[:])
	_, _ = xof.Read(kemSeed[:])
	return mlkem768.NewKeyFromSeed(kemSeed[:])
}

// GenerateMasterSeed returns a fresh cryptographically random 32-byte master seed.
func GenerateMasterSeed() ([MasterSeedSize]byte, error) {
	var seed [MasterSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return seed, err
	}
	return seed, nil
}

// PackPublicKey serializes an ML-KEM-768 public key to its canonical 1,184-byte form.
func PackPublicKey(pk *mlkem768.PublicKey) [mlkem768.PublicKeySize]byte {
	var out [mlkem768.PublicKeySize]byte
	pk.Pack(out[:])
	return out
}

// ValidatePublicKey verifies that raw is a canonical 1,184-byte ML-KEM-768 public key.
func ValidatePublicKey(raw []byte) error {
	if len(raw) != mlkem768.PublicKeySize {
		return fmt.Errorf("invalid ML-KEM-768 public key length: got %d, want %d", len(raw), mlkem768.PublicKeySize)
	}
	var pk mlkem768.PublicKey
	return pk.Unpack(raw)
}

// NewCommitteePublicKey validates and builds a CommitteePublicKey from node public keys.
func NewCommitteePublicKey(threshold int, nodes []NodePublicKey) (*CommitteePublicKey, error) {
	total := len(nodes)
	if threshold < 2 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold (%d, %d)", threshold, total)
	}
	sorted := make([]NodePublicKey, total)
	copy(sorted, nodes)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for i, n := range sorted {
		if n.ID != i+1 {
			return nil, fmt.Errorf("expected sequential node ID %d, got %d", i+1, n.ID)
		}
		if err := ValidatePublicKey(n.KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM-768 public key for node %d: %w", n.ID, err)
		}
	}
	return &CommitteePublicKey{
		Threshold: threshold,
		Total:     total,
		Nodes:     sorted,
	}, nil
}

// KEMCommitteeID returns a 32-byte SHA3-256 digest uniquely binding threshold, total, and all ML-KEM-768 keys.
func (c *CommitteePublicKey) KEMCommitteeID() [32]byte {
	h := sha3.New256()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(c.Threshold))
	binary.BigEndian.PutUint32(buf[4:8], uint32(c.Total))
	h.Write([]byte("kem-committee-id-v1"))
	h.Write(buf[:])
	for _, n := range c.Nodes {
		binary.BigEndian.PutUint32(buf[0:4], uint32(n.ID))
		h.Write(buf[0:4])
		h.Write(n.KEMPK[:])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// PackKEMBundle serializes all ML-KEM-768 public keys sequentially (n * 1,184 bytes)
// for epoch snapshots stored in KeyManagement.aggregatedCommitments[round].
func (c *CommitteePublicKey) PackKEMBundle() []byte {
	out := make([]byte, len(c.Nodes)*mlkem768.PublicKeySize)
	for i, n := range c.Nodes {
		copy(out[i*mlkem768.PublicKeySize:(i+1)*mlkem768.PublicKeySize], n.KEMPK[:])
	}
	return out
}

// CommitteePublicKeyFromKEMBundle reconstructs and validates a CommitteePublicKey
// from a packed n * 1,184-byte ML-KEM-768 public key bundle.
func CommitteePublicKeyFromKEMBundle(threshold int, kemBundle []byte) (*CommitteePublicKey, error) {
	if len(kemBundle) == 0 || len(kemBundle)%mlkem768.PublicKeySize != 0 {
		return nil, fmt.Errorf("invalid KEM bundle length %d (must be positive multiple of %d)", len(kemBundle), mlkem768.PublicKeySize)
	}
	total := len(kemBundle) / mlkem768.PublicKeySize
	if threshold < 2 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold (%d, %d)", threshold, total)
	}
	nodes := make([]NodePublicKey, total)
	for i := 0; i < total; i++ {
		nodes[i].ID = i + 1
		copy(nodes[i].KEMPK[:], kemBundle[i*mlkem768.PublicKeySize:(i+1)*mlkem768.PublicKeySize])
		if err := ValidatePublicKey(nodes[i].KEMPK[:]); err != nil {
			return nil, fmt.Errorf("invalid ML-KEM-768 public key for node %d: %w", i+1, err)
		}
	}
	return &CommitteePublicKey{
		Threshold: threshold,
		Total:     total,
		Nodes:     nodes,
	}, nil
}

// ThresholdForSize returns the dBFT threshold t = n - (n-1)/3 matching KeyManagement.numberAndThreshold().
func ThresholdForSize(n int) (int, error) {
	if n < 2 || n > 255 {
		return 0, errors.New("invalid consensus size")
	}
	return n - (n-1)/3, nil
}
