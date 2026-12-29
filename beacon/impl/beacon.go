package impl

import (
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/beacon/impl/fetcher"
	"github.com/ethereum/go-ethereum/beacon/impl/miner"
	"github.com/ethereum/go-ethereum/beacon/impl/synchronizer"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/consensus/dbft/light"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rpc"
)

type DBFT interface {
	SubscribeNewBlockEvent(ch chan<- *types.Block) event.Subscription
}

type Beacon struct {
	chain          *core.BlockChain
	miner          *miner.Miner
	synchronizer   *synchronizer.Synchronizer
	blockFetcher   *fetcher.BlockFetcher
	blockCh        chan *types.Block
	broadcastBlock fetcher.BlockBroadcasterFn
	wg             sync.WaitGroup
}

// New creates a mock beacon client with basic mining functionality. It supports customized
// fork choice rules and transaction filtering for messages from P2P beacon protocol.
func New(eth miner.Backend, downloader miner.Downloader, rpc *rpc.Client, coinbase common.Address,
	shouldPreserve miner.ShouldPreserveFn, blobFilter miner.BlobFilterFn, pqSidecarFilter miner.PQSidecarFilterFn) *Beacon {
	b := &Beacon{
		chain:   eth.BlockChain(),
		miner:   miner.New(eth, downloader, rpc, coinbase, shouldPreserve, blobFilter, pqSidecarFilter),
		blockCh: make(chan *types.Block),
	}
	return b
}

// InitSync starts the beacon synchronizer, to find the latest trusted head and trigger the EL
// synchronization on the canonical chain.
func (b *Beacon) StartSynchronizer(lightSync synchronizer.LightSyncFn) {
	localHead := b.chain.CurrentBlock()
	// Take a block that can't be reorged. As we defined in worker feedback, n-1 is the finalized block.
	if localHead.Number.Sign() > 0 {
		b.synchronizer = synchronizer.New(b.chain.GetBlockByHash(localHead.ParentHash), light.VerifyHeaders, lightSync, b.ForceBlock, b.chain.TrieDB().Disk())
	} else {
		b.synchronizer = synchronizer.New(b.chain.GetBlockByHash(localHead.Hash()), light.VerifyHeaders, lightSync, b.ForceBlock, b.chain.TrieDB().Disk())
	}
	b.synchronizer.Start()
}

type commitWitnessEngine interface {
	VerifyCommitWitness(chain consensus.ChainHeaderReader, header *types.Header, witness []byte) error
}

type commitWitnessFetcher interface {
	FetchCommitWitness(header *types.Header) []byte
}

// verifyCommitWitness verifies an ExtraV3 block's off-header CommitWitness
// (fetching it from local storage or BEACON4 peers when missing, e.g. blocks
// pulled via NewBlockHashes) and returns the block carrying the verified
// witness so BlockChain persists it atomically in the block's DB batch.
func (b *Beacon) verifyCommitWitness(block *types.Block) (*types.Block, error) {
	header := block.Header()
	if !dbftutil.IsExtraV3(header.Extra) {
		return block, nil
	}
	eng, ok := b.chain.Engine().(commitWitnessEngine)
	if !ok {
		return block, nil
	}
	witness := block.CommitWitness()
	fetched := false
	if len(witness) == 0 {
		if fetcher, ok := b.chain.Engine().(commitWitnessFetcher); ok {
			witness = fetcher.FetchCommitWitness(header)
			fetched = len(witness) > 0
		}
	}
	if err := eng.VerifyCommitWitness(b.chain, header, witness); err != nil {
		return nil, err
	}
	if fetched {
		block = block.WithCommitWitness(witness)
	}
	return block, nil
}

// StartBlockFetcher enables the block fetching functionality of the beacon client.
// This is also a part of initialization, to connect to the protocol layer.
func (b *Beacon) StartBlockFetcher(broadcastBlock fetcher.BlockBroadcasterFn, dropPeer fetcher.PeerDropFn,
	blockDataFetcher fetcher.Fetcher) {

	chainReader := fetcher.ChainReader{
		GetBlock: b.chain.GetBlockByHash,
		VerifyHeader: func(header *types.Header) error {
			return b.chain.Engine().VerifyHeader(b.chain, header)
		},
		VerifyCommitWitness: b.verifyCommitWitness,
		ChainHeight: func() uint64 {
			return b.chain.CurrentBlock().Number.Uint64()
		},
		ChainFinalizedHeight: func() uint64 {
			fblock := b.chain.CurrentFinalBlock()
			if fblock == nil {
				return 0
			}
			return fblock.Number.Uint64()
		},
	}

	b.broadcastBlock = broadcastBlock
	b.blockFetcher = fetcher.NewBlockFetcher(chainReader,
		broadcastBlock, b.InsertBlock, b.InformNewBlock,
		dropPeer, blockDataFetcher)
	b.blockFetcher.Start()
	if b.broadcastBlock != nil {
		b.wg.Add(1)
		go b.minedBroadcastLoop()
	}
}

// EnqueueBlock sends a received block to beacon for further injection.
func (b *Beacon) EnqueueBlock(peer string, block *types.Block) {
	if b.blockFetcher != nil {
		b.blockFetcher.Enqueue(peer, block)
	}
}

// NotifyBlockAnnon sends a received block announcement to beacon for further download.
func (b *Beacon) NotifyBlockAnnon(peer string, hash common.Hash, number uint64, time time.Time) {
	if b.blockFetcher != nil {
		b.blockFetcher.Notify(peer, hash, number, time)
	}
}

// InsertBlock is a universal block insert function to feed block back to EL.
func (b *Beacon) InsertBlock(block *types.Block) error {
	if err := b.miner.DispatchBlock(block, true); err != nil {
		return err
	}
	// Update the synchronizer if the EL chain is extended, here only evaluate the height.
	if latest := b.chain.CurrentHeader(); b.synchronizer != nil && latest.Number.Cmp(block.Number()) >= 0 {
		latestBlock := b.chain.GetBlockByHash(latest.Hash())
		finalized := latestBlock
		if latest.Number.Sign() > 0 {
			if parent := b.chain.GetBlockByHash(latest.ParentHash); parent != nil {
				finalized = parent
			}
		}
		if finalized != nil && latestBlock != nil {
			b.synchronizer.Update(finalized, latestBlock)
		}
	}
	return nil
}

// ForceBlock is a force block insert function to enforce start the EL synchronization.
// This is only used by CL synchronizer when the trustful target block is found.
func (b *Beacon) ForceBlock(block *types.Block) error {
	return b.miner.DispatchBlock(block, false)
}

// InformNewBlock announces a new but not verifiable block to the synchronizer.
func (b *Beacon) InformNewBlock(block *types.Block) error {
	if b.synchronizer == nil {
		if len(block.CommitWitness()) > 0 {
			block = block.WithCommitWitness(nil)
		}
		return b.InsertBlock(block)
	}
	// When the parent is already on our local chain, verify header and ExtraV3
	// CommitWitness and insert directly (updating the synchronizer on success)
	// so a spoofed tip cannot pollute synchronizer.latestHead and a verified
	// transition ExtraV3 block does not trigger a spurious light sync.
	if block.ParentHash() == b.chain.CurrentBlock().Hash() {
		if err := b.chain.Engine().VerifyHeader(b.chain, block.Header()); err != nil {
			return err
		}
		var err error
		if block, err = b.verifyCommitWitness(block); err != nil {
			return err
		}
		return b.InsertBlock(block)
	}
	return b.synchronizer.NotifyNewHead(block)
}

// Mining returns whether the beacon client is mining.
func (b *Beacon) Mining() bool {
	return b.miner.Mining()
}

// Syncing returns whether the beacon client is syncing.
func (b *Beacon) Syncing() bool {
	return b.synchronizer != nil && b.synchronizer.Syncing()
}

// InitialSynced returns whether the beacon client has ever been synced, which means a round of light sync has been completed.
func (b *Beacon) InitialSynced() bool {
	return b.synchronizer == nil || b.synchronizer.InitialSynced()
}

func (b *Beacon) SubscribeSyncingEvents(ch chan<- bool) event.Subscription {
	return b.miner.SubscribeSyncingEvents(ch)
}

// StartMining starts beacon mining.
func (b *Beacon) StartMining() {
	b.miner.Start()
}

// StopMining stops beacon mining.
func (b *Beacon) StopMining() {
	b.miner.Stop()
}

// RefreshPendingPayload requests a new block proposal from the miner. This new block will be
// committed to the consensus engine through the backend, should only be used by BFT consensus
// after view change happens, to trigger the new proposal generation and view update in miner.
func (b *Beacon) RefreshPendingPayload() error {
	return b.miner.RequestNewPayload()
}

// HasBlobs checks if the beacon client has all the blobs for the given hashes.
// This is useful for BFT consensus.
func (b *Beacon) HasBlobs(hashes []common.Hash) bool {
	return b.miner.HasBlobs(hashes)
}

// GetBlob tries to find blob data from the consensus level. This is useful for BFT
// consensus.
func (b *Beacon) GetBlob(hash common.Hash) (hexutil.Bytes, hexutil.Bytes, []hexutil.Bytes) {
	return b.miner.GetBlob(hash)
}

// RequestBlobs is a shortcut for finding missing blobs by searching the EL. This contains
// RPC requests, so don't use in BFT consensus directly. Blob hashes that can't be found
// in EL will be returned again.
func (b *Beacon) RequestBlobs(hashes []common.Hash) []common.Hash {
	return b.miner.RequestBlobs(hashes)
}

// NotifyBlobs notifies the miner about blob data seen in the beacon protocol.
func (b *Beacon) NotifyBlobs(bundle *engine.BlobsBundle) {
	b.miner.NotifyBlobs(bundle)
}

// SubscribeBlobEvents subscribes to blob events from the miner.
// This is useful for BFT consensus to listen on missing blob responses.
func (b *Beacon) SubscribeBlobEvents(ch chan<- []common.Hash) event.Subscription {
	return b.miner.SubscribeBlobEvents(ch)
}

// HasPQSidecar checks if the beacon client has the given PQ envelope sidecar cached.
func (b *Beacon) HasPQSidecar(hash common.Hash) bool {
	return b.miner.HasPQSidecar(hash)
}

// HasPQSidecars checks if the beacon client has all the given PQ envelope sidecars cached.
func (b *Beacon) HasPQSidecars(hashes []common.Hash) bool {
	return b.miner.HasPQSidecars(hashes)
}

// GetPQSidecar returns a verified PQ envelope sidecar from the beacon client's cache.
func (b *Beacon) GetPQSidecar(hash common.Hash) (*antimev.PQSidecarEntry, bool) {
	return b.miner.GetPQSidecar(hash)
}

// CanAcceptPQSidecarAccount checks the per-account unmined PQ sidecar quota.
func (b *Beacon) CanAcceptPQSidecarAccount(sender common.Address) bool {
	return b.miner.CanAcceptPQSidecarAccount(sender)
}

// ReservePQSidecarAccount atomically reserves an in-flight per-account quota
// slot prior to MPCitH-VE proof verification.
func (b *Beacon) ReservePQSidecarAccount(sender common.Address) (func(), bool) {
	return b.miner.ReservePQSidecarAccount(sender)
}

// NotifyPQSidecar stores a verified PQ envelope sidecar (e.g. from RPC upload)
// and notifies consensus subscribers waiting for it.
func (b *Beacon) NotifyPQSidecar(entry *antimev.PQSidecarEntry) error {
	return b.miner.NotifyPQSidecar(entry)
}

// NotifyPQSidecars stores verified PQ envelope sidecars received from beacon P2P peers
// and returns the hashes that were newly added.
func (b *Beacon) NotifyPQSidecars(entries []*antimev.PQSidecarEntry) []common.Hash {
	return b.miner.NotifyPQSidecars(entries)
}

// RemovePQSidecars evicts confirmed PQ envelope sidecars from the cache.
func (b *Beacon) RemovePQSidecars(hashes []common.Hash) {
	b.miner.RemovePQSidecars(hashes)
}

// PinPQSidecars pins active consensus proposal PQ sidecar hashes against eviction.
func (b *Beacon) PinPQSidecars(hashes []common.Hash) {
	b.miner.PinPQSidecars(hashes)
}

// SubscribePQSidecarEvents subscribes to PQ sidecar availability events from the miner.
func (b *Beacon) SubscribePQSidecarEvents(ch chan<- []common.Hash) event.Subscription {
	return b.miner.SubscribePQSidecarEvents(ch)
}

// Close closes the beacon client service.
func (b *Beacon) Close() error {
	b.miner.Close()
	if b.blockFetcher != nil {
		b.blockFetcher.Stop()
	}
	if b.synchronizer != nil {
		b.synchronizer.Close()
	}
	close(b.blockCh)
	b.wg.Wait()

	log.Info("Beacon stopped")
	return nil
}

// BlockBroadcaster returns the channel for block broadcasting.
func (b *Beacon) BlockBroadcaster() chan<- *types.Block {
	return b.blockCh
}

// minedBroadcastLoop sends mined blocks to connected peers.
func (b *Beacon) minedBroadcastLoop() {
	defer b.wg.Done()

	for block := range b.blockCh {
		b.broadcastBlock(block, true)  // First propagate block to peers
		b.broadcastBlock(block, false) // Only then announce to the rest
	}
}
