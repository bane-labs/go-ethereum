package beacon

import (
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/forkid"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/rlp"
)

// Constants to match up protocol versions and messages
const (
	BEACON3 = 3
	BEACON4 = 4
)

// ProtocolName is the official short name of the `beacon` protocol used during
// devp2p capability negotiation.
const ProtocolName = "beacon"

// ProtocolVersions are the supported versions of the `beacon` protocol (first
// is primary).
var ProtocolVersions = []uint{BEACON3, BEACON4}

// protocolLengths are the number of implemented message corresponding to
// different protocol versions.
var protocolLengths = map[uint]uint64{BEACON3: 12, BEACON4: 17}

// maxMessageSize is the maximum cap on the size of a protocol message.
const maxMessageSize = 10 * 1024 * 1024

const (
	StatusMsg                 = 0x00 // Status message
	NewBlockHashesMsg         = 0x01 // New block hashes message
	NewBlockMsg               = 0x02 // New block message
	NewBlobsRootMsg           = 0x03 // New blobs root message
	GetBlobsMsg               = 0x04 // Get blobs message
	BlobsMsg                  = 0x05 // Blobs message
	GetBatchBlobsMsg          = 0x06 // Get batch blobs message
	BatchBlobsMsg             = 0x07 // Batch blobs message
	GetPendingTransactionsMsg = 0x08 // Get pending transactions message
	PendingTransactionsMsg    = 0x09 // Pending transactions message
	GetPendingBlobsMsg        = 0x0A // Get pending blobs message
	PendingBlobsMsg           = 0x0B // Pending blobs message
	NewPQSidecarHashesMsg     = 0x0C // New pending PQ envelope sidecar hash announcement
	GetPendingPQSidecarsMsg   = 0x0D // Get pending PQ envelope sidecars message
	PendingPQSidecarsMsg      = 0x0E // Pending PQ envelope sidecars response message
	GetCommitWitnessMsg       = 0x0F // Get ExtraV3 off-header commit witness by block hash
	CommitWitnessMsg          = 0x10 // ExtraV3 off-header commit witness response message
)

var (
	errNoStatusMsg             = errors.New("no status message")
	errMsgTooLarge             = errors.New("message too long")
	errDecode                  = errors.New("invalid message")
	errInvalidMsgCode          = errors.New("invalid message code")
	errProtocolVersionMismatch = errors.New("protocol version mismatch")
	errNetworkIDMismatch       = errors.New("network ID mismatch")
	errGenesisMismatch         = errors.New("genesis mismatch")
	errForkIDRejected          = errors.New("fork ID rejected")
)

// Packet represents a p2p message in the `beacon` protocol.
type Packet interface {
	Name() string // Name returns a string corresponding to the message type.
	Kind() byte   // Kind returns the message type.
}

// StatusPacket is the network packet for the status message.
type StatusPacket struct {
	ProtocolVersion uint32
	NetworkID       uint64
	TD              *big.Int
	Head            common.Hash
	HeadNumber      uint64
	Genesis         common.Hash
	ForkID          forkid.ID
	BlobSync        bool
}

// NewBlockHashesPacket is the network packet for the block announcements.
type NewBlockHashesPacket []struct {
	Hash   common.Hash // Hash of one particular block being announced
	Number uint64      // Number of one particular block being announced
}

// Unpack retrieves the block hashes and numbers from the announcement packet
// and returns them in a split flat format that's more consistent with the
// internal data structures.
func (p *NewBlockHashesPacket) Unpack() ([]common.Hash, []uint64) {
	var (
		hashes  = make([]common.Hash, len(*p))
		numbers = make([]uint64, len(*p))
	)
	for i, body := range *p {
		hashes[i], numbers[i] = body.Hash, body.Number
	}
	return hashes, numbers
}

// NewBlockPacket is the network packet for the block propagation message.
type NewBlockPacket struct {
	Block         *types.Block
	TD            *big.Int
	AccessList    *bal.BlockAccessList // The accessList in the types.Block will not be encoded, so here we have added it separately.
	CommitWitness []byte               `rlp:"optional"` // Off-header t-of-n ECDSA commit witness for ExtraV3 tip verification.
}

// NewBlobsRootPacket is the network packet for blobs block hash.
type NewBlobsRootPacket struct {
	BlockHash common.Hash
}

// GetBlobsPacket is the request packet for blob query by block hash.
type GetBlobsPacket struct {
	RequestId uint64
	BlockHash common.Hash
	Ttl       uint8
}

// BlobsPacket is the response packet for blobs by block hash.
type BlobsPacket struct {
	RequestId uint64
	Sidecars  types.BlobSidecars
}

// BlobsRLP is used for replying to blobs by block hash requests, in cases
// where we already have them RLP-encoded, and thus can avoid the decode-encode
// roundtrip.
type BlobsRLPPacket struct {
	RequestId        uint64
	BlobsRLPResponse rlp.RawValue
}

// GetBatchBlobsRequest represents a blobs query.
type GetBatchBlobsRequest []common.Hash

// GetBatchBlobsPacket is the request packet for batch blob query by block hashes.
type GetBatchBlobsPacket struct {
	RequestId uint64
	GetBatchBlobsRequest
}

// BatchBlobsResponse is the response packet for blobs by block hash.
type BatchBlobsResponse [][]*types.BlobTxSidecar

// BatchBlobsPacket is the response packet for batch blobs by block hashes.
type BatchBlobsPacket struct {
	RequestId uint64
	BatchBlobsResponse
}

// BatchBlobsRLPResponse is used for replying to blobs by block hash requests, in cases
// where we already have them RLP-encoded, and thus can avoid the decode-encode
// roundtrip.
type BatchBlobsRLPResponse []rlp.RawValue

// BatchBlobsRLPPacket is the BatchBlobsRLPResponse with request ID wrapping.
type BatchBlobsRLPPacket struct {
	RequestId uint64
	BatchBlobsRLPResponse
}

// GetPendingTransactionsRequest represents a pending transaction query.
type GetPendingTransactionsRequest []common.Hash

// GetPendingTransactionsPacket represents a pending transaction query with request ID wrapping.
type GetPendingTransactionsPacket struct {
	RequestId uint64
	GetPendingTransactionsRequest
}

// PendingTransactionsResponse is the network packet for pending transaction distribution.
type PendingTransactionsResponse []*types.Transaction

// PendingTransactionsPacket is the network packet for pending transaction distribution
// with request ID wrapping.
type PendingTransactionsPacket struct {
	RequestId uint64
	PendingTransactionsResponse
}

// PendingTransactionsRLPResponse is the network packet for pending transaction distribution, used
// in the cases we already have them in rlp-encoded form
type PendingTransactionsRLPResponse []rlp.RawValue

// PendingTransactionsRLPPacket is PendingTransactionsRLPResponse with request ID wrapping.
type PendingTransactionsRLPPacket struct {
	RequestId uint64
	PendingTransactionsRLPResponse
}

// GetPendingBlobsRequest represents a pending blob query.
type GetPendingBlobsRequest []common.Hash

// GetPendingBlobsPacket represents a pending blob query with request ID wrapping.
type GetPendingBlobsPacket struct {
	RequestId uint64
	GetPendingBlobsRequest
}

// PendingBlobsResponse is the network packet for pending blob distribution.
type PendingBlobsResponse struct {
	Commitments []hexutil.Bytes
	Blobs       []hexutil.Bytes
	Proofs      []hexutil.Bytes
}

// PendingBlobsPacket is the network packet for pending blob distribution
// with request ID wrapping.
type PendingBlobsPacket struct {
	RequestId uint64
	PendingBlobsResponse
}

// NewPQSidecarHashesPacket announces newly cached pending PQ envelope sidecar hashes.
type NewPQSidecarHashesPacket []common.Hash

// GetPendingPQSidecarsRequest represents a pending PQ sidecar query by hash.
type GetPendingPQSidecarsRequest []common.Hash

// GetPendingPQSidecarsPacket represents a pending PQ sidecar query with request ID wrapping.
type GetPendingPQSidecarsPacket struct {
	RequestId uint64
	GetPendingPQSidecarsRequest
}

// PendingPQSidecar carries a single PQ envelope sidecar together with its epoch,
// 68-byte EnvelopeContext, and sender's 65-byte ECDSA AuthSig so peers can
// pre-authenticate before running MPCitH-VE proof verification.
type PendingPQSidecar struct {
	Epoch   uint32
	Context []byte
	AuthSig []byte
	Raw     []byte
}

// Hash returns the canonical 32-byte PQSidecar hash (SHA3-384[:32] of Raw).
func (p *PendingPQSidecar) Hash() common.Hash {
	if p == nil {
		return common.Hash{}
	}
	return antimev.ComputePQSidecarHash(p.Raw)
}

// PendingPQSidecarsResponse is the network payload for pending PQ sidecar distribution.
type PendingPQSidecarsResponse []*PendingPQSidecar

// PendingPQSidecarsPacket is the network packet for pending PQ sidecar distribution
// with request ID wrapping.
type PendingPQSidecarsPacket struct {
	RequestId uint64
	PendingPQSidecarsResponse
}

// GetCommitWitnessPacket requests the ExtraV3 off-header commit witness for BlockHash.
type GetCommitWitnessPacket struct {
	RequestId uint64
	BlockHash common.Hash
}

// CommitWitnessPacket returns the ExtraV3 off-header commit witness bytes (empty if unavailable).
type CommitWitnessPacket struct {
	RequestId uint64
	Witness   []byte
}

func (*StatusPacket) Name() string { return "Status" }
func (*StatusPacket) Kind() byte   { return StatusMsg }

func (*NewBlockHashesPacket) Name() string { return "NewBlockHashes" }
func (*NewBlockHashesPacket) Kind() byte   { return NewBlockHashesMsg }

func (*NewBlockPacket) Name() string { return "NewBlock" }
func (*NewBlockPacket) Kind() byte   { return NewBlockMsg }

func (*NewBlobsRootPacket) Name() string { return "NewBlobsRoot" }
func (*NewBlobsRootPacket) Kind() byte   { return NewBlobsRootMsg }

func (*GetBlobsPacket) Name() string { return "GetBlobs" }
func (*GetBlobsPacket) Kind() byte   { return GetBlobsMsg }

func (*BlobsPacket) Name() string { return "Blobs" }
func (*BlobsPacket) Kind() byte   { return BlobsMsg }

func (*GetBatchBlobsPacket) Name() string { return "GetBatchBlobs" }
func (*GetBatchBlobsPacket) Kind() byte   { return GetBatchBlobsMsg }

func (*BatchBlobsPacket) Name() string { return "BatchBlobs" }
func (*BatchBlobsPacket) Kind() byte   { return BatchBlobsMsg }

func (*GetPendingTransactionsRequest) Name() string { return "GetPendingTransactions" }
func (*GetPendingTransactionsRequest) Kind() byte   { return GetPendingTransactionsMsg }

func (*PendingTransactionsResponse) Name() string { return "PendingTransactions" }
func (*PendingTransactionsResponse) Kind() byte   { return PendingTransactionsMsg }

func (*GetPendingBlobsRequest) Name() string { return "GetPendingBlobs" }
func (*GetPendingBlobsRequest) Kind() byte   { return GetPendingBlobsMsg }

func (*PendingBlobsResponse) Name() string { return "PendingBlobs" }
func (*PendingBlobsResponse) Kind() byte   { return PendingBlobsMsg }

func (*NewPQSidecarHashesPacket) Name() string { return "NewPQSidecarHashes" }
func (*NewPQSidecarHashesPacket) Kind() byte   { return NewPQSidecarHashesMsg }

func (*GetPendingPQSidecarsRequest) Name() string { return "GetPendingPQSidecars" }
func (*GetPendingPQSidecarsRequest) Kind() byte   { return GetPendingPQSidecarsMsg }

func (*PendingPQSidecarsResponse) Name() string { return "PendingPQSidecars" }
func (*PendingPQSidecarsResponse) Kind() byte   { return PendingPQSidecarsMsg }

func (*GetCommitWitnessPacket) Name() string { return "GetCommitWitness" }
func (*GetCommitWitnessPacket) Kind() byte   { return GetCommitWitnessMsg }

func (*CommitWitnessPacket) Name() string { return "CommitWitness" }
func (*CommitWitnessPacket) Kind() byte   { return CommitWitnessMsg }
