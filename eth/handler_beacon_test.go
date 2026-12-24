package eth

import (
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/beacon/engine"
	beaconfetch "github.com/ethereum/go-ethereum/beacon/impl/fetcher"
	beaconSync "github.com/ethereum/go-ethereum/beacon/impl/synchronizer"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/eth/protocols/beacon"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

// testBeaconHandler is a mock event handler to listen for inbound network requests
// on the `beacon` protocol and convert them into a more easily testable form.
type testBeaconHandler struct {
	blockBroadcasts event.Feed
}

func (h *testBeaconHandler) Chain() *core.BlockChain                    { panic("no backing chain") }
func (h *testBeaconHandler) RunPeer(*beacon.Peer, beacon.Handler) error { panic("not used in tests") }
func (h *testBeaconHandler) PeerInfo(enode.ID) interface{}              { panic("not used in tests") }

func (h *testBeaconHandler) Handle(peer *beacon.Peer, packet beacon.Packet) error {
	switch packet := packet.(type) {
	case *beacon.NewBlockPacket:
		h.blockBroadcasts.Send(packet.Block)
		return nil

	default:
		panic(fmt.Sprintf("unexpected beacon packet type in tests: %T", packet))
	}
}

// Tests that blocks are broadcast to a sqrt number of peers only.
func TestBroadcastBlock1Peer(t *testing.T)    { testBroadcastBlock(t, 1, 1) }
func TestBroadcastBlock2Peers(t *testing.T)   { testBroadcastBlock(t, 2, 1) }
func TestBroadcastBlock3Peers(t *testing.T)   { testBroadcastBlock(t, 3, 1) }
func TestBroadcastBlock4Peers(t *testing.T)   { testBroadcastBlock(t, 4, 2) }
func TestBroadcastBlock5Peers(t *testing.T)   { testBroadcastBlock(t, 5, 2) }
func TestBroadcastBlock8Peers(t *testing.T)   { testBroadcastBlock(t, 9, 3) }
func TestBroadcastBlock12Peers(t *testing.T)  { testBroadcastBlock(t, 12, 3) }
func TestBroadcastBlock16Peers(t *testing.T)  { testBroadcastBlock(t, 16, 4) }
func TestBroadcastBloc26Peers(t *testing.T)   { testBroadcastBlock(t, 26, 5) }
func TestBroadcastBlock100Peers(t *testing.T) { testBroadcastBlock(t, 100, 10) }

func testBroadcastBlock(t *testing.T, peers, bcasts int) {
	t.Parallel()

	// Create a source handler to broadcast blocks from and a number of sinks
	// to receive them.
	source := newTestHandlerWithBlocks(1, ethconfig.FullSync)
	defer source.close()

	sinks := make([]*testBeaconHandler, peers)
	for i := 0; i < len(sinks); i++ {
		sinks[i] = new(testBeaconHandler)
	}
	// Interconnect all the sink handlers with the source handler
	for i, sink := range sinks {
		sink := sink // Closure for gorotuine below

		sourcePipe, sinkPipe := p2p.MsgPipe()
		defer sourcePipe.Close()
		defer sinkPipe.Close()

		sourcePeer := beacon.NewPeer(beacon.BEACON4, p2p.NewPeerPipe(enode.ID{byte(i)}, "", nil, sourcePipe), sourcePipe)
		sinkPeer := beacon.NewPeer(beacon.BEACON4, p2p.NewPeerPipe(enode.ID{0}, "", nil, sinkPipe), sinkPipe)
		defer sourcePeer.Close()
		defer sinkPeer.Close()

		go source.handler.runBeaconPeer(sourcePeer, func(peer *beacon.Peer) error {
			return beacon.Handle((*beaconHandler)(source.handler), peer)
		})
		if err := sinkPeer.Handshake(1, source.chain, false); err != nil {
			t.Fatalf("failed to run protocol handshake")
		}
		go beacon.Handle(sink, sinkPeer)
	}
	// Subscribe to all the block channels
	blockChs := make([]chan *types.Block, len(sinks))
	for i := 0; i < len(sinks); i++ {
		blockChs[i] = make(chan *types.Block, 1)
		defer close(blockChs[i])

		sub := sinks[i].blockBroadcasts.Subscribe(blockChs[i])
		defer sub.Unsubscribe()
	}
	// Initiate a block propagation across the peers
	time.Sleep(100 * time.Millisecond)
	header := source.chain.CurrentBlock()
	source.handler.BroadcastBlock(source.chain.GetBlock(header.Hash(), header.Number.Uint64()), true)

	// Iterate through all the sinks and ensure the correct number got the block
	done := make(chan struct{}, peers)
	for _, ch := range blockChs {
		ch := ch
		go func() {
			<-ch
			done <- struct{}{}
		}()
	}
	var received int
	for {
		select {
		case <-done:
			received++

		case <-time.After(100 * time.Millisecond):
			if received != bcasts {
				t.Errorf("broadcast count mismatch: have %d, want %d", received, bcasts)
			}
			return
		}
	}
}

// Tests that a propagated malformed block (uncles or transactions don't match
// with the hashes in the header) gets discarded and not broadcast forward.
func TestBroadcastMalformedBlock(t *testing.T) { testBroadcastMalformedBlock(t, beacon.BEACON4) }

func testBroadcastMalformedBlock(t *testing.T, protocol uint) {
	t.Parallel()

	// Create a source handler to broadcast blocks from and a number of sinks
	// to receive them.
	source := newTestHandlerWithBlocks(1, ethconfig.FullSync)
	defer source.close()

	// Create a source handler to send messages through and a sink peer to receive them
	p2pSrc, p2pSink := p2p.MsgPipe()
	defer p2pSrc.Close()
	defer p2pSink.Close()

	src := beacon.NewPeer(protocol, p2p.NewPeerPipe(enode.ID{1}, "", nil, p2pSrc), p2pSrc)
	sink := beacon.NewPeer(protocol, p2p.NewPeerPipe(enode.ID{2}, "", nil, p2pSink), p2pSink)
	defer src.Close()
	defer sink.Close()

	go source.handler.runBeaconPeer(src, func(peer *beacon.Peer) error {
		return beacon.Handle((*beaconHandler)(source.handler), peer)
	})
	// Run the handshake locally to avoid spinning up a sink handler
	if err := sink.Handshake(1, source.chain, false); err != nil {
		t.Fatalf("failed to run protocol handshake")
	}
	// After the handshake completes, the source handler should stream the sink
	// the blocks, subscribe to inbound network events
	backend := new(testBeaconHandler)

	blocks := make(chan *types.Block, 1)
	sub := backend.blockBroadcasts.Subscribe(blocks)
	defer sub.Unsubscribe()

	go beacon.Handle(backend, sink)

	// Create various combinations of malformed blocks
	head := source.chain.CurrentBlock()
	block := source.chain.GetBlock(head.Hash(), head.Number.Uint64())

	malformedUncles := head
	malformedUncles.UncleHash[0]++
	malformedTransactions := head
	malformedTransactions.TxHash[0]++
	malformedEverything := head
	malformedEverything.UncleHash[0]++
	malformedEverything.TxHash[0]++

	// Try to broadcast all malformations and ensure they all get discarded
	for _, header := range []*types.Header{malformedUncles, malformedTransactions, malformedEverything} {
		block := types.NewBlockWithHeader(header).WithBody(types.Body{Transactions: block.Transactions(), Uncles: block.Uncles()})
		if err := src.SendNewBlock(block, big.NewInt(131136)); err != nil {
			t.Fatalf("failed to broadcast block: %v", err)
		}
		select {
		case <-blocks:
			t.Fatalf("malformed block forwarded")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Test that a valid blob bundle is accepted and forwarded to the beacon notifier.
type testBeaconNotifier struct {
	bundle     *engine.BlobsBundle
	pqSidecars map[common.Hash]*antimev.PQSidecarEntry
}

func (n *testBeaconNotifier) StartSynchronizer(beaconSync.LightSyncFn) {}
func (n *testBeaconNotifier) StartBlockFetcher(beaconfetch.BlockBroadcasterFn, beaconfetch.PeerDropFn, beaconfetch.Fetcher) {
}
func (n *testBeaconNotifier) NotifyBlockAnnon(string, common.Hash, uint64, time.Time) {}
func (n *testBeaconNotifier) EnqueueBlock(string, *types.Block)                       {}
func (n *testBeaconNotifier) GetTransaction(common.Hash) *types.Transaction           { return nil }
func (n *testBeaconNotifier) NotifyTransactions([]*types.Transaction)                 {}
func (n *testBeaconNotifier) GetBlob(common.Hash) (hexutil.Bytes, hexutil.Bytes, []hexutil.Bytes) {
	return nil, nil, nil
}
func (n *testBeaconNotifier) RequestBlobs(hashes []common.Hash) []common.Hash { return nil }
func (n *testBeaconNotifier) NotifyBlobs(blobs *engine.BlobsBundle)           { n.bundle = blobs }
func (n *testBeaconNotifier) HasPQSidecar(h common.Hash) bool {
	_, ok := n.pqSidecars[h]
	return ok
}
func (n *testBeaconNotifier) GetPQSidecar(h common.Hash) (*antimev.PQSidecarEntry, bool) {
	e, ok := n.pqSidecars[h]
	return e, ok
}
func (n *testBeaconNotifier) NotifyPQSidecars(entries []*antimev.PQSidecarEntry) []common.Hash {
	if n.pqSidecars == nil {
		n.pqSidecars = make(map[common.Hash]*antimev.PQSidecarEntry)
	}
	var added []common.Hash
	for _, e := range entries {
		if _, exists := n.pqSidecars[e.Hash]; !exists {
			n.pqSidecars[e.Hash] = e
			added = append(added, e.Hash)
		}
	}
	return added
}

func TestHandleCachedBlobsValidBundle(t *testing.T) {
	t.Parallel()

	blobCount := 3
	bundle := engine.BlobsBundle{
		Blobs:       make([]hexutil.Bytes, 0, blobCount),
		Commitments: make([]hexutil.Bytes, 0, blobCount),
		Proofs:      make([]hexutil.Bytes, 0, blobCount*kzg4844.CellsPerBlob),
	}
	for i := range blobCount {
		blob := kzg4844.Blob{}
		blob[0] = byte(i)
		blob[1] = byte(i + 1)
		commitment, err := kzg4844.BlobToCommitment(&blob)
		if err != nil {
			t.Fatalf("failed to compute commitment for blob %d: %v", i, err)
		}
		proofs, err := kzg4844.ComputeCellProofs(&blob)
		if err != nil {
			t.Fatalf("failed to compute proofs for blob %d: %v", i, err)
		}
		bundle.Blobs = append(bundle.Blobs, hexutil.Bytes(blob[:]))
		bundle.Commitments = append(bundle.Commitments, hexutil.Bytes(commitment[:]))
		for _, proof := range proofs {
			bundle.Proofs = append(bundle.Proofs, hexutil.Bytes(proof[:]))
		}
	}
	if len(bundle.Proofs) != blobCount*kzg4844.CellsPerBlob {
		t.Fatalf("expected %d proofs, got %d", blobCount*kzg4844.CellsPerBlob, len(bundle.Proofs))
	}

	notifier := &testBeaconNotifier{}
	h := &beaconHandler{beacon: notifier}
	packet := &beacon.PendingBlobsPacket{PendingBlobsResponse: beacon.PendingBlobsResponse{
		Blobs:       bundle.Blobs,
		Commitments: bundle.Commitments,
		Proofs:      bundle.Proofs,
	}}
	if err := h.handlePendingBlobs(nil, packet); err != nil {
		t.Fatalf("valid pending blob bundle rejected: %v", err)
	}
	if notifier.bundle == nil {
		t.Fatal("beacon notifier did not receive valid blob bundle")
	}
}

func TestHandlePendingPQSidecars(t *testing.T) {
	t.Parallel()

	goodSC := &beacon.PendingPQSidecar{Epoch: 3, Context: make([]byte, 68), Raw: []byte("valid-pq-sidecar")}
	badSC := &beacon.PendingPQSidecar{Epoch: 3, Context: make([]byte, 68), Raw: []byte("bad-pq-sidecar")}
	goodHash := goodSC.Hash()

	notifier := &testBeaconNotifier{}
	h := &beaconHandler{
		beacon: notifier,
		peers:  newPeerSet(),
		verifyPQSidecar: func(sc *beacon.PendingPQSidecar) (*antimev.PQSidecarEntry, error) {
			if sc.Hash() != goodHash {
				return nil, antimev.ErrInvalidPQEnvelope
			}
			return &antimev.PQSidecarEntry{
				Hash:  goodHash,
				Epoch: sc.Epoch,
				Raw:   sc.Raw,
			}, nil
		},
	}

	peer := beacon.NewPeer(beacon.BEACON4, p2p.NewPeer(enode.ID{1}, "test", nil), nil)
	defer peer.Close()

	packet := &beacon.PendingPQSidecarsPacket{
		RequestId:                 7,
		PendingPQSidecarsResponse: beacon.PendingPQSidecarsResponse{goodSC, badSC},
	}
	if err := h.handlePendingPQSidecars(peer, packet); err != nil {
		t.Fatalf("handlePendingPQSidecars returned unexpected error: %v", err)
	}
	if !notifier.HasPQSidecar(goodHash) {
		t.Fatal("expected valid PQ sidecar to be forwarded to beacon notifier")
	}
	if notifier.HasPQSidecar(badSC.Hash()) {
		t.Fatal("expected invalid PQ sidecar to be rejected")
	}
}
