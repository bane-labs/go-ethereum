package dbft

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	ecrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/nspcc-dev/dbft"
)

var _ dbft.Block[common.Hash, *types.Transaction] = (*Block)(nil)

// NsInS is the number of nanoseconds in second.
const NsInS = 1000_000_000

// Block is a wrapper around Eth block that implements [dbft.Block] interface and is
// sufficient for dBFT operations.
type Block struct {
	// isLegacy denotes whether Block is aimed to be used with dBFT anti-MEV extension disabled.
	isLegacy            bool
	header              *types.Header
	withdrawals         []*types.Withdrawal
	transactions        []*types.Transaction
	accessList          *bal.BlockAccessList
	localSignatureBytes []byte

	// Local data got after [dbft.Block] construction. Always non-nil in a properly
	// constructed Block.
	state    *state.StateDB
	receipts types.Receipts

	// pqSidecarHashes records the SHA3-256 sidecar hashes of all V2 PQ Envelopes
	// from the pre-decryption PreBlock so processBlockCb can release their
	// PQSidecarPool quota after confirmation even after decryption replaces
	// envelopes with inner transactions.
	pqSidecarHashes []common.Hash
}

// PrevHash implements [dbft.Block] interface.
func (b *Block) PrevHash() common.Hash {
	return b.header.ParentHash
}

// Timestamp implements [dbft.Block] interface.
func (b *Block) Timestamp() uint64 {
	return b.header.Time * NsInS
}

// Index implements [dbft.Block] interface.
func (b *Block) Index() uint32 {
	return uint32(b.header.Number.Uint64())
}

// MerkleRoot implements [dbft.Block] interface.
func (b *Block) MerkleRoot() common.Hash {
	return b.header.Root
}

// Transactions implements [dbft.Block] interface.
func (b *Block) Transactions() []*types.Transaction {
	return b.transactions
}

// SetTransactions implements [dbft.Block] interface. It does not change the
// underlying block.
func (b *Block) SetTransactions(txx []*types.Transaction) {
	if b.isLegacy {
		b.transactions = txx
		return
	}
	// With anti-MEV dBFT extension enabled, this callback is useless. Block's
	// transactions are filled and finalized earlier in NewBlockFromContext.
}

// Signature implements [dbft.Block] interface.
func (b *Block) Signature() []byte {
	return b.localSignatureBytes
}

// Sign implements [dbft.Block] interface.
func (b *Block) Sign(key dbft.PrivateKey) error {
	sighash, err := key.(*Signer).signBlock(b.header.Extra, dbftRLP(b.header))
	if err != nil {
		return fmt.Errorf("failed to sign dbftRLP header: %w", err)
	}

	b.localSignatureBytes = sighash
	return nil
}

// Verify implements [dbft.Block] interface.
func (b *Block) Verify(pub dbft.PublicKey, sign []byte) error {
	extra := dbftutil.Extra(b.header.Extra)
	switch v := extra.Version(); v {
	case dbftutil.ExtraV0:
		sealHash := HonestSealHashV0(b.header)
		pubkey, err := ecrypto.Ecrecover(sealHash.Bytes(), sign)
		if err != nil {
			return fmt.Errorf("failed to recover public key from signature: %w", err)
		}
		if pub.(*PublicKey).Account != ecrypto.PubkeyBytesToAddress(pubkey) {
			return errors.New("invalid block signature")
		}
	case dbftutil.ExtraV3:
		switch ss := extra.SignatureScheme(); ss {
		case dbftutil.ExtraV3ECDSAScheme:
			sealHash := HonestSealHashV0(b.header)
			pubkey, err := ecrypto.Ecrecover(sealHash.Bytes(), sign)
			if err != nil {
				return fmt.Errorf("failed to recover public key from signature: %w", err)
			}
			if pub.(*PublicKey).Account != ecrypto.PubkeyBytesToAddress(pubkey) {
				return errors.New("invalid block signature")
			}
		default:
			return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedBlockSignatureScheme, ss)
		}
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		switch ss := extra.SignatureScheme(); ss {
		case dbftutil.ExtraV1ECDSAScheme:
			sealHash := HonestSealHashV0(b.header)
			pubkey, err := ecrypto.Ecrecover(sealHash.Bytes(), sign)
			if err != nil {
				return fmt.Errorf("failed to recover public key from signature: %w", err)
			}
			if pub.(*PublicKey).Account != ecrypto.PubkeyBytesToAddress(pubkey) {
				return errors.New("invalid block signature")
			}
		case dbftutil.ExtraV1ThresholdScheme:
			// We don't have a way to verify signature share, because the only way to
			// verify is to collect at least M shares and verify *the group* of shares
			// against *the global* public key. Hence, always consider Commit as valid
			// at this stage.
			return nil
		default:
			return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedBlockSignatureScheme, ss)
		}
	default:
		return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, v)
	}

	return nil
}

// Hash implements [dbft.Block] interface. Hash returns unsealed block hash that doesn't
// include Nonce, MixDigest fields and Extra's signature part, thus, can be used
// only for worker's block identification and information purposes.
func (b *Block) Hash() common.Hash {
	return WorkerSealHash(b.header)
}
