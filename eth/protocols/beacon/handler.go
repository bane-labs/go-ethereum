package beacon

import (
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/metrics"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

// Handler is a callback to invoke from an outside runner after the boilerplate
// exchanges have passed.
type Handler func(peer *Peer) error

type Backend interface {
	// RunPeer is invoked when a peer joins on the `beacon` protocol. The handler
	// should do any peer maintenance work, handshakes and validations. If all
	// is passed, control should be given back to the `handler` to process the
	// inbound messages going forward.
	RunPeer(peer *Peer, handler Handler) error

	// PeerInfo retrieves all known `beacon` information about a peer.
	PeerInfo(id enode.ID) interface{}

	// Handle is a callback to be invoked when a data packet is received from
	// the remote peer. Only packets not consumed by the protocol handler will
	// be forwarded to the backend.
	Handle(peer *Peer, packet Packet) error
}

// MakeProtocols constructs the P2P protocol definitions for `beacon`.
func MakeProtocols(backend Backend) []p2p.Protocol {
	protocols := make([]p2p.Protocol, len(ProtocolVersions))
	for i, version := range ProtocolVersions {
		protocols[i] = p2p.Protocol{
			Name:    ProtocolName,
			Version: version,
			Length:  protocolLengths[version],
			Run: func(p *p2p.Peer, rw p2p.MsgReadWriter) error {
				peer := NewPeer(version, p, rw)
				defer peer.Close()

				return backend.RunPeer(peer, func(peer *Peer) error {
					return Handle(backend, peer)
				})
			},
			NodeInfo: func() interface{} {
				return nodeInfo()
			},
			PeerInfo: func(id enode.ID) interface{} {
				return backend.PeerInfo(id)
			},
			Attributes: []enr.Entry{&enrEntry{}},
		}
	}
	return protocols
}

// NodeInfo represents a short summary of the `beacon` sub-protocol metadata
// known about the host peer.
type NodeInfo struct{}

// nodeInfo retrieves some `beacon` protocol metadata about the running host node.
func nodeInfo() *NodeInfo {
	return &NodeInfo{}
}

// Handle is the callback invoked to manage the life cycle of a `beacon` peer.
// When this function terminates, the peer is disconnected.
func Handle(backend Backend, peer *Peer) error {
	for {
		if err := handleMessage(backend, peer); err != nil {
			peer.Log().Debug("Message handling failed in `beacon`", "err", err)
			return err
		}
	}
}

type msgHandler func(backend Backend, msg Decoder, peer *Peer) error
type Decoder interface {
	Decode(val interface{}) error
	Time() time.Time
}

var beacon3 = map[uint64]msgHandler{
	NewBlockHashesMsg:         handleNewBlockhashes,
	NewBlockMsg:               handleNewBlock,
	NewBlobsRootMsg:           handleNewBlobsRoot,
	GetBlobsMsg:               handleGetBlobs,
	BlobsMsg:                  handleBlobs,
	GetBatchBlobsMsg:          handleGetBatchBlobs,
	BatchBlobsMsg:             handleBatchBlobs,
	GetPendingTransactionsMsg: handleGetPendingTransactions,
	PendingTransactionsMsg:    handlePendingTransactions,
	GetPendingBlobsMsg:        handleGetPendingBlobs,
	PendingBlobsMsg:           handlePendingBlobs,
}

var beacon4 = map[uint64]msgHandler{
	NewBlockHashesMsg:       handleNewBlockhashes,
	NewBlockMsg:             handleNewBlock,
	NewBlobsRootMsg:         handleNewBlobsRoot,
	GetBlobsMsg:             handleGetBlobs,
	BlobsMsg:                handleBlobs,
	GetBatchBlobsMsg:        handleGetBatchBlobs,
	BatchBlobsMsg:           handleBatchBlobs,
	GetPendingBlobsMsg:      handleGetPendingBlobs,
	PendingBlobsMsg:         handlePendingBlobs,
	NewPQSidecarHashesMsg:   handleNewPQSidecarHashes,
	GetPendingPQSidecarsMsg: handleGetPendingPQSidecars,
	PendingPQSidecarsMsg:    handlePendingPQSidecars,
	GetCommitWitnessMsg:     handleGetCommitWitness,
	CommitWitnessMsg:        handleCommitWitness,
}

// handleMessage is invoked whenever an inbound message is received from a
// remote peer on the `beacon` protocol. The remote connection is torn down upon
// returning any error.
func handleMessage(backend Backend, peer *Peer) error {
	// Read the next message from the remote peer, and ensure it's fully consumed
	msg, err := peer.rw.ReadMsg()
	if err != nil {
		return err
	}
	if msg.Size > maxMessageSize {
		return fmt.Errorf("%w: %v > %v", errMsgTooLarge, msg.Size, maxMessageSize)
	}
	defer msg.Discard()

	var handlers map[uint64]msgHandler
	if peer.version == BEACON3 {
		handlers = beacon3
	} else if peer.version == BEACON4 {
		handlers = beacon4
	} else {
		return fmt.Errorf("unknown beacon protocol version: %v", peer.version)
	}

	// Track the amount of time it takes to serve the request and run the handler
	if metrics.Enabled() {
		h := fmt.Sprintf("%s/%s/%d/%#02x", p2p.HandleHistName, ProtocolName, peer.Version(), msg.Code)
		defer func(start time.Time) {
			sampler := func() metrics.Sample {
				return metrics.ResettingSample(
					metrics.NewExpDecaySample(1028, 0.015),
				)
			}
			metrics.GetOrRegisterHistogramLazy(h, nil, sampler).Update(time.Since(start).Microseconds())
		}(time.Now())
	}
	if handler := handlers[msg.Code]; handler != nil {
		return handler(backend, msg, peer)
	}
	return fmt.Errorf("%w: %v", errInvalidMsgCode, msg.Code)
}
