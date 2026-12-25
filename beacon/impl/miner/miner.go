package miner

import (
	"errors"
	"sync"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rpc"
)

// ShouldPreserveFn is the type of function to determine whether a block should be preserved in reorg.
type ShouldPreserveFn func(header *types.Header) bool

// BlobFilterFn is the type of function to filter blob hashes before they are sent to subscribers.
type BlobFilterFn func(blobs []common.Hash) []common.Hash

// PQSidecarFilterFn filters newly cached PQ sidecar hashes before notifying subscribers.
type PQSidecarFilterFn func(hashes []common.Hash) []common.Hash

// Backend wraps all methods required for mining. Only full node is capable
// to offer all the functions here.
type Backend interface {
	BlockChain() *core.BlockChain
	Engine() consensus.Engine

	Synced() bool
}

// Downloader wraps all methods required for mining.
type Downloader interface {
	SubscribeSyncEvents(ch chan<- downloader.SyncEvent) event.Subscription
}

// Miner is the main object which takes care of submitting new work to consensus
// engine and gathering the sealing result.
type Miner struct {
	backend    Backend
	downloader Downloader
	exitCh     chan struct{}
	startCh    chan struct{}
	stopCh     chan struct{}

	worker        *worker
	syncingFeed   event.Feed              // Event feed for syncing status changes, a CL notifier as proxy
	blobFeed      event.Feed              // Event feed for new blob data delivered through CL
	pqSidecarFeed event.Feed              // Event feed for new PQ envelope sidecars delivered through CL
	scope         event.SubscriptionScope // Subscription scope for miner events

	blobFilter      BlobFilterFn           // Optional filter for blob subscription
	pqSidecarFilter PQSidecarFilterFn      // Optional filter for PQ sidecar subscription
	pqSidecarPool   *antimev.PQSidecarPool // Ephemeral in-memory pool of verified PQ envelope sidecars

	wg sync.WaitGroup
}

func New(eth Backend, downloader Downloader, rpc *rpc.Client, coinbase common.Address,
	shouldPreserve ShouldPreserveFn, blobFilter BlobFilterFn, pqSidecarFilter PQSidecarFilterFn) *Miner {
	pqPool := antimev.NewPQSidecarPool(
		antimev.DefaultPQSidecarMaxEntries,
		antimev.DefaultPQSidecarMaxPerAccount,
		antimev.DefaultPQSidecarTTL,
	)
	miner := &Miner{
		backend:         eth,
		downloader:      downloader,
		exitCh:          make(chan struct{}),
		startCh:         make(chan struct{}),
		stopCh:          make(chan struct{}),
		worker:          newWorker(eth, rpc, coinbase, shouldPreserve, pqPool),
		blobFilter:      blobFilter,
		pqSidecarFilter: pqSidecarFilter,
		pqSidecarPool:   pqPool,
	}
	miner.wg.Add(1)
	go miner.update()
	return miner
}

// DispatchBlock sends back a mined block to EL. This will perform reorg checks if
// required.
func (miner *Miner) DispatchBlock(block *types.Block, reorgCheck bool) error {
	return miner.worker.feedback(block, reorgCheck)
}

// RequestNewPayload triggers a new block building manually.
// It returns an error if the miner is not currently mining.
func (miner *Miner) RequestNewPayload() error {
	if !miner.worker.isMining() {
		return errors.New("working not mining")
	}
	select {
	case miner.worker.startCh <- struct{}{}:
	case <-miner.exitCh:
	default:
	}
	return nil
}

// HasBlobs checks if the miner has all the blobs for the given hashes.
func (miner *Miner) HasBlobs(hashes []common.Hash) bool {
	return miner.worker.hasBlobs(hashes)
}

// GetBlob tries to find blob data from the latest payload that the
// miner has seen.
func (miner *Miner) GetBlob(hash common.Hash) (hexutil.Bytes, hexutil.Bytes, []hexutil.Bytes) {
	return miner.worker.getBlob(hash)
}

// RequestBlobs fetches available blobs from EL and returns hashes that still not found.
// Only V1 blobs are supported, so ensure the beacon runs on Osaka upgrade.
func (miner *Miner) RequestBlobs(hashes []common.Hash) []common.Hash {
	bundle, missing := miner.worker.fetchBlobs(hashes)
	// Notify in the same way as if the blobs were received from the beacon protocol.
	if bundle != nil {
		miner.NotifyBlobs(bundle)
	}
	return missing
}

// NotifyBlobs notifies the miner about blob data seen in the beacon protocol.
func (miner *Miner) NotifyBlobs(bundle *engine.BlobsBundle) {
	if bundle == nil || len(bundle.Blobs) == 0 {
		return
	}
	if len(bundle.Commitments) != len(bundle.Blobs) || len(bundle.Proofs) != len(bundle.Blobs)*kzg4844.CellProofsPerBlob {
		log.Warn("Invalid blob bundle lengths", "blobs", len(bundle.Blobs), "commitments", len(bundle.Commitments), "proofs", len(bundle.Proofs))
		return
	}
	hashes := make([]common.Hash, 0, len(bundle.Commitments))
	for _, cmt := range bundle.Commitments {
		hashes = append(hashes, convertKzgCommitmentToVersionedHash(cmt))
	}
	if miner.blobFilter != nil {
		hashes = miner.blobFilter(hashes)
	}
	if len(hashes) == 0 {
		return
	}
	miner.worker.cacheBlobs(hashes, bundle)
	miner.blobFeed.Send(hashes)
}

// HasPQSidecar reports whether a single PQ envelope sidecar hash is cached.
func (miner *Miner) HasPQSidecar(hash common.Hash) bool {
	return miner.pqSidecarPool.Has(hash)
}

// HasPQSidecars reports whether all given PQ envelope sidecar hashes are cached.
func (miner *Miner) HasPQSidecars(hashes []common.Hash) bool {
	for _, h := range hashes {
		if !miner.pqSidecarPool.Has(h) {
			return false
		}
	}
	return true
}

// GetPQSidecar returns a cached verified PQ envelope sidecar entry.
func (miner *Miner) GetPQSidecar(hash common.Hash) (*antimev.PQSidecarEntry, bool) {
	return miner.pqSidecarPool.Get(hash)
}

// CanAcceptPQSidecarAccount checks the per-account unmined PQ sidecar quota.
func (miner *Miner) CanAcceptPQSidecarAccount(sender common.Address) bool {
	return miner.pqSidecarPool.CanAcceptAccount(sender)
}

// ReservePQSidecarAccount atomically reserves an in-flight per-account quota
// slot prior to MPCitH-VE proof verification.
func (miner *Miner) ReservePQSidecarAccount(sender common.Address) (func(), bool) {
	return miner.pqSidecarPool.ReserveAccount(sender)
}

// NotifyPQSidecar caches a single verified PQ sidecar (e.g. from RPC upload)
// and notifies consensus subscribers if they are waiting on it.
func (miner *Miner) NotifyPQSidecar(entry *antimev.PQSidecarEntry) error {
	if entry == nil {
		return antimev.ErrInvalidPQEnvelope
	}
	if err := miner.pqSidecarPool.Add(entry); err != nil {
		return err
	}
	notify := []common.Hash{entry.Hash}
	if miner.pqSidecarFilter != nil {
		notify = miner.pqSidecarFilter(notify)
	}
	if len(notify) > 0 {
		miner.pqSidecarFeed.Send(notify)
	}
	return nil
}

// NotifyPQSidecars caches a batch of verified PQ sidecars received over the
// beacon P2P protocol and returns the hashes that were newly inserted.
func (miner *Miner) NotifyPQSidecars(entries []*antimev.PQSidecarEntry) []common.Hash {
	if len(entries) == 0 {
		return nil
	}
	added := make([]common.Hash, 0, len(entries))
	for _, entry := range entries {
		if entry == nil || miner.pqSidecarPool.Has(entry.Hash) {
			continue
		}
		if err := miner.pqSidecarPool.Add(entry); err != nil {
			log.Debug("Failed to cache inbound PQ sidecar", "hash", entry.Hash, "err", err)
			continue
		}
		added = append(added, entry.Hash)
	}
	if len(added) == 0 {
		return nil
	}
	notify := added
	if miner.pqSidecarFilter != nil {
		notify = miner.pqSidecarFilter(added)
	}
	if len(notify) > 0 {
		miner.pqSidecarFeed.Send(notify)
	}
	return added
}

// RemovePQSidecars evicts confirmed PQ sidecar entries to release per-account quota.
func (miner *Miner) RemovePQSidecars(hashes []common.Hash) {
	miner.pqSidecarPool.RemoveBatch(hashes)
}

// PinPQSidecars pins active proposal PQ sidecar hashes against TTL/LRU eviction.
func (miner *Miner) PinPQSidecars(hashes []common.Hash) {
	miner.pqSidecarPool.SetPinned(hashes)
}

// update keeps track of the downloader events. Please be aware that this is a one shot type of update loop.
// It's entered once and as soon as `Done` or `Failed` has been broadcasted the events are unregistered and
// the loop is exited. This to prevent a major security vuln where external parties can DOS you with blocks
// and halt your mining operation for as long as the DOS continues.
func (miner *Miner) update() {
	defer miner.wg.Done()

	var syncCh = make(chan downloader.SyncEvent, 10)
	sub := miner.downloader.SubscribeSyncEvents(syncCh)
	defer func() {
		if syncCh != nil {
			sub.Unsubscribe()
			close(syncCh)
		}
	}()

	shouldStart := false
	canStart := true
	for {
		select {
		case ev := <-syncCh:
			switch ev.Type {
			case downloader.SyncStarted:
				wasMining := miner.Mining()
				miner.worker.stopMining()
				canStart = false
				if wasMining {
					// Resume mining after sync was finished
					shouldStart = true
					log.Info("Mining aborted due to sync")
				}
				miner.worker.syncing.Store(true)
				miner.syncingFeed.Send(true)

			case downloader.SyncFailed:
				canStart = true
				if shouldStart {
					miner.worker.startMining()
				}
				miner.worker.syncing.Store(false)
				miner.syncingFeed.Send(false)

			case downloader.SyncCompleted:
				canStart = true
				if shouldStart {
					miner.worker.startMining()
				}
				miner.worker.syncing.Store(false)
				miner.syncingFeed.Send(false)

				// Stop reacting to downloader events
				sub.Unsubscribe()
				close(syncCh)
				syncCh = nil
			}
		case <-miner.startCh:
			if canStart {
				miner.worker.startMining()
			}
			shouldStart = true
		case <-miner.stopCh:
			shouldStart = false
			miner.worker.stopMining()
		case <-miner.exitCh:
			miner.worker.close()
			return
		}
	}
}

func (miner *Miner) Start() {
	select {
	case miner.startCh <- struct{}{}:
	case <-miner.exitCh:
	}
}

func (miner *Miner) Stop() {
	select {
	case miner.stopCh <- struct{}{}:
	case <-miner.exitCh:
	}
}

func (miner *Miner) Close() {
	miner.scope.Close()
	close(miner.exitCh)
	miner.wg.Wait()
}

// Mining returns whether the miner is currently mining.
func (miner *Miner) Mining() bool {
	return miner.worker.isMining()
}

// SubscribeSyncingEvents subscribes to syncing status changes, should only be used in CL.
func (miner *Miner) SubscribeSyncingEvents(ch chan<- bool) event.Subscription {
	return miner.scope.Track(miner.syncingFeed.Subscribe(ch))
}

// SubscribeBlobEvents subscribes to blob events from the miner, should only be used in CL.
func (miner *Miner) SubscribeBlobEvents(ch chan<- []common.Hash) event.Subscription {
	return miner.scope.Track(miner.blobFeed.Subscribe(ch))
}

// SubscribePQSidecarEvents subscribes to PQ sidecar availability events from the miner.
func (miner *Miner) SubscribePQSidecarEvents(ch chan<- []common.Hash) event.Subscription {
	return miner.scope.Track(miner.pqSidecarFeed.Subscribe(ch))
}
