package beacon

import (
	"math/big"
	"math/rand/v2"
	"sync"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/tracker"
	"github.com/ethereum/go-ethereum/rlp"
)

const (
	// maxKnownBlocks is the maximum block hashes to keep in the known list
	// before starting to randomly evict them.
	maxKnownBlocks = 1024

	// maxQueuedBlocks is the maximum number of block propagations to queue up before
	// dropping broadcasts. There's not much point in queueing stale blocks, so a few
	// that might cover uncles should be enough.
	maxQueuedBlocks = 4

	// maxQueuedBlockAnns is the maximum number of block announcements to queue up before
	// dropping broadcasts. Similarly to block propagations, there's no point to queue
	// above some healthy uncle limit, so use that.
	maxQueuedBlockAnns = 4

	// maxKnownBlobs is the maximum block hashes to keep in the known list
	// before starting to randomly evict them.
	maxKnownBlobs = 512

	// blobBufferSize is the maximum number of batch blobs can be hold before sending
	blobBufferSize = 4

	// maxKnownPQSidecars is the maximum pending PQ sidecar hashes tracked per peer.
	maxKnownPQSidecars = 2048

	// pqSidecarAnnounceBufferSize is the maximum queued PQ sidecar hash announcements per peer.
	pqSidecarAnnounceBufferSize = 128
)

// Peer is a collection of relevant information we have about a `beacon` peer.
type Peer struct {
	id string // Unique ID for the peer, cached

	*p2p.Peer                   // The embedded P2P package peer
	rw        p2p.MsgReadWriter // Input/output streams for blob
	version   uint              // Protocol version negotiated
	tracker   *tracker.Tracker

	head       common.Hash // Latest advertised head block hash
	headNumber uint64      // Latest advertised head block number
	td         *big.Int    // Latest advertised head block total difficulty

	knownBlocks     *knownCache            // Set of block hashes known to be known by this peer
	queuedBlocks    chan *blockPropagation // Queue of blocks to broadcast to the peer
	queuedBlockAnns chan *types.Block      // Queue of blocks to announce to the peer

	blobSync          bool                                // Enable blob sidecar synchronization
	knownBlobs        *knownCache                         // Set of blob hashes known to be known by this peer
	blobRootAnnounce  chan common.Hash                    // Channel used to queue blobs block hash announcement requests
	knownPQSidecars   *knownCache                         // Set of PQ sidecar hashes known to be held by this peer
	pqSidecarAnnounce chan common.Hash                    // Channel used to queue pending PQ sidecar hash announcements
	pqSidecarReqs     map[uint64]map[common.Hash]struct{} // In-flight GetPendingPQSidecars request hash sets keyed by RequestId

	reqDispatch chan *request  // Dispatch channel to send requests and track then until fulfillment
	reqCancel   chan *cancel   // Dispatch channel to cancel pending requests and untrack them
	resDispatch chan *response // Dispatch channel to fulfil pending requests and untrack them

	term chan struct{} // Termination channel to stop the broadcasters
	lock sync.RWMutex  // Mutex protecting the internal fields
}

// NewPeer create a wrapper for a network connection and negotiated protocol
// version.
func NewPeer(version uint, p *p2p.Peer, rw p2p.MsgReadWriter) *Peer {
	cap := p2p.Cap{Name: ProtocolName, Version: version}
	id := p.ID().String()
	peer := &Peer{
		id:                id,
		Peer:              p,
		rw:                rw,
		version:           version,
		tracker:           tracker.New(cap, id, 5*time.Minute),
		knownBlocks:       newKnownCache(maxKnownBlocks),
		queuedBlocks:      make(chan *blockPropagation, maxQueuedBlocks),
		queuedBlockAnns:   make(chan *types.Block, maxQueuedBlockAnns),
		knownBlobs:        newKnownCache(maxKnownBlobs),
		blobRootAnnounce:  make(chan common.Hash, blobBufferSize),
		knownPQSidecars:   newKnownCache(maxKnownPQSidecars),
		pqSidecarAnnounce: make(chan common.Hash, pqSidecarAnnounceBufferSize),
		pqSidecarReqs:     make(map[uint64]map[common.Hash]struct{}),
		reqDispatch:       make(chan *request),
		reqCancel:         make(chan *cancel),
		resDispatch:       make(chan *response),
		term:              make(chan struct{}),
	}
	go peer.broadcastBlocks()
	go peer.announceBlobRoot()
	go peer.dispatcher()

	return peer
}

// Close signals the broadcast goroutine to terminate. Only ever call this if
// you created the peer yourself via NewPeer. Otherwise let whoever created it
// clean it up!
func (p *Peer) Close() {
	close(p.term)
}

// ID retrieves the peer's unique identifier.
func (p *Peer) ID() string {
	return p.id
}

// Version retrieves the peer's negotiated `beacon` protocol version.
func (p *Peer) Version() uint {
	return p.version
}

// BlobSync retrieves the blob sync switch of the peer.
func (p *Peer) BlobSync() bool {
	return p.blobSync
}

// Head retrieves the current head hash and total difficulty of the peer.
func (p *Peer) Head() (hash common.Hash, td *big.Int, number uint64) {
	p.lock.RLock()
	defer p.lock.RUnlock()

	copy(hash[:], p.head[:])
	return hash, new(big.Int).Set(p.td), p.headNumber
}

// SetHead updates the head hash and total difficulty of the peer.
func (p *Peer) SetHead(hash common.Hash, td *big.Int, number uint64) {
	p.lock.Lock()
	defer p.lock.Unlock()

	copy(p.head[:], hash[:])
	p.td.Set(td)
	p.headNumber = number
}

// KnownBlock returns whether peer is known to already have a block.
func (p *Peer) KnownBlock(hash common.Hash) bool {
	return p.knownBlocks.Contains(hash)
}

// markBlock marks a block as known for the peer, ensuring that the block will
// never be propagated to this particular peer.
func (p *Peer) markBlock(hash common.Hash) {
	// If we reached the memory allowance, drop a previously known block hash
	p.knownBlocks.Add(hash)
}

// SendNewBlockHashes announces the availability of a number of blocks through
// a hash notification.
func (p *Peer) SendNewBlockHashes(hashes []common.Hash, numbers []uint64) error {
	// Mark all the block hashes as known, but ensure we don't overflow our limits
	p.knownBlocks.Add(hashes...)

	request := make(NewBlockHashesPacket, len(hashes))
	for i := 0; i < len(hashes); i++ {
		request[i].Hash = hashes[i]
		request[i].Number = numbers[i]
	}
	return p2p.Send(p.rw, NewBlockHashesMsg, request)
}

// AsyncSendNewBlockHash queues the availability of a block for propagation to a
// remote peer. If the peer's broadcast queue is full, the event is silently
// dropped.
func (p *Peer) AsyncSendNewBlockHash(block *types.Block) {
	select {
	case p.queuedBlockAnns <- block:
		// Mark all the block hash as known, but ensure we don't overflow our limits
		p.knownBlocks.Add(block.Hash())
	default:
		p.Log().Debug("Dropping block announcement", "number", block.NumberU64(), "hash", block.Hash())
	}
}

// SendNewBlock propagates an entire block to a remote peer.
func (p *Peer) SendNewBlock(block *types.Block, td *big.Int) error {
	// Mark all the block hash as known, but ensure we don't overflow our limits
	p.knownBlocks.Add(block.Hash())
	var witness []byte
	if p.version >= BEACON4 {
		witness = block.CommitWitness()
	}
	return p2p.Send(p.rw, NewBlockMsg, &NewBlockPacket{
		Block:         block,
		TD:            td,
		AccessList:    block.AccessList(),
		CommitWitness: witness,
	})
}

// AsyncSendNewBlock queues an entire block for propagation to a remote peer. If
// the peer's broadcast queue is full, the event is silently dropped.
func (p *Peer) AsyncSendNewBlock(block *types.Block, td *big.Int) {
	select {
	case p.queuedBlocks <- &blockPropagation{block: block, td: td}:
		// Mark all the block hash as known, but ensure we don't overflow our limits
		p.knownBlocks.Add(block.Hash())
	default:
		p.Log().Debug("Dropping block propagation", "number", block.NumberU64(), "hash", block.Hash())
	}
}

// ReplyBlobsRLP is the response to GetBlobs.
func (p *Peer) ReplyBlobsRLP(id uint64, blobs rlp.RawValue) error {
	return p2p.Send(p.rw, BlobsMsg, &BlobsRLPPacket{
		RequestId:        id,
		BlobsRLPResponse: blobs,
	})
}

// RequestBlobs sends GetBlobsMsg by request block hash.
func (p *Peer) RequestBlobs(hash common.Hash, sink chan *Response, ttl uint8) (*Request, error) {
	id := rand.Uint64()

	req := &Request{
		id:       id,
		sink:     sink,
		code:     GetBlobsMsg,
		want:     BlobsMsg,
		numItems: 1,
		data: &GetBlobsPacket{
			RequestId: id,
			BlockHash: hash,
			Ttl:       ttl,
		},
	}

	if err := p.dispatchRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// ReplyBatchBlobsRLP is the response to GetBatchBlobs.
func (p *Peer) ReplyBatchBlobsRLP(id uint64, blobs []rlp.RawValue) error {
	return p2p.Send(p.rw, BatchBlobsMsg, &BatchBlobsRLPPacket{
		RequestId:             id,
		BatchBlobsRLPResponse: blobs,
	})
}

// RequestBatchBlobs sends GetBatchBlobsMsg by request block hash.
func (p *Peer) RequestBatchBlobs(hashes []common.Hash, sink chan *Response) (*Request, error) {
	id := rand.Uint64()

	req := &Request{
		id:       id,
		sink:     sink,
		code:     GetBatchBlobsMsg,
		want:     BatchBlobsMsg,
		numItems: len(hashes),
		data: &GetBatchBlobsPacket{
			RequestId:            id,
			GetBatchBlobsRequest: hashes,
		},
	}

	if err := p.dispatchRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// KnownBlockBlobs returns whether peer is known to already have a block's blobs.
func (p *Peer) KnownBlockBlobs(blockHash common.Hash) bool {
	return p.knownBlobs.Contains(blockHash)
}

// markBlockBlobs marks blobs as known for the peer, ensuring that they
// will never be repropagated to this particular peer.
func (p *Peer) markBlockBlobs(blockHash common.Hash) {
	if !p.knownBlobs.Contains(blockHash) {
		// If we reached the memory allowance, drop a previously known block hash
		p.knownBlobs.Add(blockHash)
	}
}

// sendNewBlobsRoot sends blobs block hash to the remote peer.
func (p *Peer) sendNewBlobsRoot(hash common.Hash) error {
	p.markBlockBlobs(hash)
	return p2p.Send(p.rw, NewBlobsRootMsg, &NewBlobsRootPacket{BlockHash: hash})
}

// AsyncSendNewBlobsRoot queues a blobs block hash announcement to a remote peer. If
// the peer's broadcast queue is full, the event is silently dropped.
func (p *Peer) AsyncSendNewBlobsRoot(hash common.Hash) {
	select {
	case p.blobRootAnnounce <- hash:
	case <-p.term:
		p.Log().Debug("Dropping blob block hash propagation for closed peer", "block hash", hash)
	default:
		p.Log().Debug("Dropping blob block hash propagation for abnormal peer", "block hash", hash)
	}
}

// ReplyPendingTransactionsRLP is the response to RequestPendingTransactions.
func (p *Peer) ReplyPendingTransactionsRLP(id uint64, hashes []common.Hash, txs []rlp.RawValue) error {
	return p2p.Send(p.rw, PendingTransactionsMsg, &PendingTransactionsRLPPacket{
		RequestId:                      id,
		PendingTransactionsRLPResponse: txs,
	})
}

// RequestPendingTransactions fetches a batch of pending transactions from a remote node.
func (p *Peer) RequestPendingTransactions(hashes []common.Hash) error {
	p.Log().Debug("Fetching batch of pending transactions", "count", len(hashes))
	id := rand.Uint64()

	p.tracker.Track(tracker.Request{
		ID:       id,
		ReqCode:  GetPendingTransactionsMsg,
		RespCode: PendingTransactionsMsg,
		Size:     len(hashes),
	})
	return p2p.Send(p.rw, GetPendingTransactionsMsg, &GetPendingTransactionsPacket{
		RequestId:                     id,
		GetPendingTransactionsRequest: hashes,
	})
}

// ReplyPendingBlobsRLP is the response to RequestPendingBlobs.
func (p *Peer) ReplyPendingBlobs(id uint64, hashes []common.Hash, bundle *engine.BlobsBundle) error {
	res := PendingBlobsResponse{
		Commitments: bundle.Commitments,
		Blobs:       bundle.Blobs,
		Proofs:      bundle.Proofs,
	}

	return p2p.Send(p.rw, PendingBlobsMsg, &PendingBlobsPacket{
		RequestId:            id,
		PendingBlobsResponse: res,
	})
}

// RequestPendingBlobs fetches a batch of pending blobs from a remote node.
func (p *Peer) RequestPendingBlobs(hashes []common.Hash) error {
	p.Log().Debug("Fetching batch of pending blobs", "count", len(hashes))
	id := rand.Uint64()

	p.tracker.Track(tracker.Request{
		ID:       id,
		ReqCode:  GetPendingBlobsMsg,
		RespCode: PendingBlobsMsg,
		Size:     len(hashes),
	})
	return p2p.Send(p.rw, GetPendingBlobsMsg, &GetPendingBlobsPacket{
		RequestId:              id,
		GetPendingBlobsRequest: hashes,
	})
}

// KnownPQSidecar returns whether the peer is known to already have a PQ sidecar hash.
func (p *Peer) KnownPQSidecar(hash common.Hash) bool {
	return p.knownPQSidecars.Contains(hash)
}

// markPQSidecar marks a PQ sidecar hash as known for the peer.
func (p *Peer) markPQSidecar(hash common.Hash) {
	p.knownPQSidecars.Add(hash)
}

// SendNewPQSidecarHashes announces newly cached PQ sidecar hashes to a BEACON4+ peer.
func (p *Peer) SendNewPQSidecarHashes(hashes []common.Hash) error {
	if p.version < BEACON4 || len(hashes) == 0 {
		return nil
	}
	p.knownPQSidecars.Add(hashes...)
	pkt := NewPQSidecarHashesPacket(hashes)
	return p2p.Send(p.rw, NewPQSidecarHashesMsg, &pkt)
}

// AsyncSendNewPQSidecarHash queues a pending PQ sidecar hash announcement to a remote peer.
func (p *Peer) AsyncSendNewPQSidecarHash(hash common.Hash) {
	if p.version < BEACON4 {
		return
	}
	select {
	case p.pqSidecarAnnounce <- hash:
	case <-p.term:
		p.Log().Debug("Dropping PQ sidecar announcement for closed peer", "hash", hash)
	default:
		p.Log().Debug("Dropping PQ sidecar announcement for slow peer", "hash", hash)
	}
}

// RequestPendingPQSidecars fetches a batch of pending PQ sidecars from a BEACON4+ peer.
func (p *Peer) RequestPendingPQSidecars(hashes []common.Hash) error {
	if p.version < BEACON4 || len(hashes) == 0 {
		return nil
	}
	// Deduplicate requested hashes and record them for response validation.
	dedup := make([]common.Hash, 0, len(hashes))
	reqSet := make(map[common.Hash]struct{}, len(hashes))
	for _, h := range hashes {
		if _, dup := reqSet[h]; dup {
			continue
		}
		reqSet[h] = struct{}{}
		dedup = append(dedup, h)
	}
	p.Log().Debug("Fetching batch of pending PQ sidecars", "count", len(dedup))
	id := rand.Uint64()

	if err := p.tracker.Track(tracker.Request{
		ID:       id,
		ReqCode:  GetPendingPQSidecarsMsg,
		RespCode: PendingPQSidecarsMsg,
		Size:     len(dedup),
	}); err != nil {
		return err
	}
	p.lock.Lock()
	if len(p.pqSidecarReqs) >= 256 {
		// Defensive bound against timed-out requests accumulating in memory.
		clear(p.pqSidecarReqs)
	}
	p.pqSidecarReqs[id] = reqSet
	p.lock.Unlock()

	if err := p2p.Send(p.rw, GetPendingPQSidecarsMsg, &GetPendingPQSidecarsPacket{
		RequestId:                   id,
		GetPendingPQSidecarsRequest: dedup,
	}); err != nil {
		p.lock.Lock()
		delete(p.pqSidecarReqs, id)
		p.lock.Unlock()
		return err
	}
	return nil
}

// consumePQSidecarReq removes and returns the requested hash set for reqID.
func (p *Peer) consumePQSidecarReq(reqID uint64) map[common.Hash]struct{} {
	p.lock.Lock()
	defer p.lock.Unlock()
	reqSet := p.pqSidecarReqs[reqID]
	delete(p.pqSidecarReqs, reqID)
	return reqSet
}

// ReplyPendingPQSidecars responds to a GetPendingPQSidecars request.
func (p *Peer) ReplyPendingPQSidecars(id uint64, sidecars []*PendingPQSidecar) error {
	return p2p.Send(p.rw, PendingPQSidecarsMsg, &PendingPQSidecarsPacket{
		RequestId:                 id,
		PendingPQSidecarsResponse: sidecars,
	})
}

// RequestCommitWitness requests the ExtraV3 off-header commit witness for hash
// from a BEACON4+ peer.
func (p *Peer) RequestCommitWitness(hash common.Hash, sink chan *Response) (*Request, error) {
	if p.version < BEACON4 {
		return nil, errProtocolVersionMismatch
	}
	id := rand.Uint64()
	req := &Request{
		id:       id,
		sink:     sink,
		code:     GetCommitWitnessMsg,
		want:     CommitWitnessMsg,
		numItems: 1,
		data: &GetCommitWitnessPacket{
			RequestId: id,
			BlockHash: hash,
		},
	}
	if err := p.dispatchRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// ReplyCommitWitness responds to a GetCommitWitness request.
func (p *Peer) ReplyCommitWitness(id uint64, witness []byte) error {
	return p2p.Send(p.rw, CommitWitnessMsg, &CommitWitnessPacket{
		RequestId: id,
		Witness:   witness,
	})
}

// knownCache is a cache for known hashes.
type knownCache struct {
	hashes mapset.Set[common.Hash]
	max    int
}

// newKnownCache creates a new knownCache with a max capacity.
func newKnownCache(max int) *knownCache {
	return &knownCache{
		max:    max,
		hashes: mapset.NewSet[common.Hash](),
	}
}

// Add adds a list of elements to the set.
func (k *knownCache) Add(hashes ...common.Hash) {
	for k.hashes.Cardinality() > max(0, k.max-len(hashes)) {
		k.hashes.Pop()
	}
	for _, hash := range hashes {
		k.hashes.Add(hash)
	}
}

// Contains returns whether the given item is in the set.
func (k *knownCache) Contains(hash common.Hash) bool {
	return k.hashes.Contains(hash)
}

// Cardinality returns the number of elements in the set.
func (k *knownCache) Cardinality() int {
	return k.hashes.Cardinality()
}
