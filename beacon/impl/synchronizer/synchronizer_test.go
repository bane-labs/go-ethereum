package synchronizer

import (
	"math/big"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/params"
)

func newCanonical(n int) []*types.Block {
	// Create a database pre-initialize with a genesis block.
	gspec := &core.Genesis{
		Config: params.TestChainConfig,
	}
	_, bs, _ := core.GenerateChainWithGenesis(gspec, ethash.NewFaker(), n, nil)
	return append([]*types.Block{gspec.ToBlock()}, bs...)
}

func newTestSynchronizer(chain []*types.Block, complete completeFn) *Synchronizer {
	// Create a test-use synchronizer which use a local chain as the feed.
	lightVerify := func(headers []*types.Header) bool {
		return true
	}
	lightSync := func(extend BeaconExtendFn, complete func(), start chan *types.Header) error {
		var trustedHeader *types.Header
		var shouldSync atomic.Bool
		for {
			// If the node is going down, unblock.
			select {
			case header, ok := <-start:
				if !ok {
					return nil
				}
				if !shouldSync.Load() {
					trustedHeader = header
					shouldSync.Store(true)
				}
			default:
			}
			// Do nothing if should wait.
			if !shouldSync.Load() {
				time.Sleep(time.Millisecond * 100)
				continue
			}
			// Skip the download, mock the result.
			startIndex := trustedHeader.Number.Uint64()
			// If the trusted header is beyond what we have, signal completion
			if startIndex >= uint64(len(chain)) {
				shouldSync.Store(false)
				complete()
				continue
			}
			endIndex := startIndex + ExpectedHeadersNum
			if endIndex > uint64(len(chain)) {
				endIndex = uint64(len(chain))
			}
			newBlocks := chain[startIndex:endIndex]
			if len(newBlocks) == 0 {
				shouldSync.Store(false)
				complete()
				continue
			}
			headers := make([]*types.Header, len(newBlocks))
			for i := range len(newBlocks) {
				headers[i] = newBlocks[i].Header()
			}
			finalized := newBlocks[0]
			latest := newBlocks[len(newBlocks)-1]
			if len(newBlocks) > 1 {
				finalized = newBlocks[len(newBlocks)-2]
			}
			completed := len(newBlocks) < ExpectedHeadersNum
			trustedHeader = finalized.Header()
			if _, err := extend(headers, finalized, latest, completed); err != nil {
				shouldSync.Store(false)
				complete()
				continue
			}
			if completed {
				shouldSync.Store(false)
				complete()
			}
		}
	}
	return New(chain[0], lightVerify, lightSync, complete, memorydb.New())
}

func TestSynchronizerStatic(t *testing.T) {
	chain := newCanonical(2048)
	complete := func(block *types.Block) error {
		t.Logf("chain trust extends to %d", block.NumberU64())
		return nil
	}
	syncer := newTestSynchronizer(chain, complete)
	syncer.Start()
	defer syncer.Stop()
	// Should be able to sync and finish automatically.
	timer := time.NewTimer(time.Second * 3)
	for syncer.trustedHead.NumberU64() < chain[len(chain)-2].NumberU64() {
		select {
		case <-timer.C:
			t.Fatalf("Failed to sync chain in three seconds")
		default:
		}
	}
	if len(syncer.pendingChains) > 0 {
		t.Fatalf("pending chain number mismatch, got %d, want %d", len(syncer.pendingChains), 0)
	}
}

func TestSynchronizerContinues(t *testing.T) {
	chain := newCanonical(2048)
	complete := func(block *types.Block) error {
		t.Logf("chain trust extends to %d", block.NumberU64())
		return nil
	}
	syncer := newTestSynchronizer(chain, complete)
	syncer.Start()
	defer syncer.Stop()
	// Start from the half, syner should be able to connect the annonced chain.
	for i := len(chain) / 2; i < len(chain)-1; i++ {
		syncer.NotifyNewHead(chain[i])
	}
	timer := time.NewTimer(time.Second * 3)
	for syncer.trustedHead.NumberU64() < chain[len(chain)-3].NumberU64() {
		select {
		case <-timer.C:
			t.Fatalf("Failed to sync chain in three seconds")
		default:
		}
	}
	// Should continue to execute complete after synced.
	err := syncer.NotifyNewHead(chain[len(chain)-1])
	if err != nil {
		t.Fatal(err)
	}
	if syncer.trustedHead.NumberU64() < chain[len(chain)-2].NumberU64() {
		t.Fatalf("trusted chain height mismatch, got %d, want %d", syncer.trustedHead.NumberU64(), chain[len(chain)-2].NumberU64())
	}
	if len(syncer.pendingChains) > 0 {
		t.Fatalf("pending chain number mismatch, got %d, want %d", len(syncer.pendingChains), 0)
	}
}

func TestSynchronizerDisordered(t *testing.T) {
	chain := newCanonical(256)
	complete := func(block *types.Block) error {
		t.Logf("chain trust extends to %d", block.NumberU64())
		return nil
	}
	syncer := newTestSynchronizer(chain, complete)
	syncer.Start()
	defer syncer.Stop()
	// Start from the half, but random annonce.
	annBlocks := chain[len(chain)/2 : len(chain)-1]
	rand.Shuffle(len(annBlocks), func(i, j int) {
		annBlocks[i], annBlocks[j] = annBlocks[j], annBlocks[i]
	})
	for _, block := range annBlocks {
		syncer.NotifyNewHead(block)
	}
	timer := time.NewTimer(time.Second * 3)
	for syncer.trustedHead.NumberU64() < chain[len(chain)-3].NumberU64() {
		select {
		case <-timer.C:
			t.Fatalf("Failed to sync chain in three seconds")
		default:
		}
	}
	// Should continue to execute complete after synced.
	err := syncer.NotifyNewHead(chain[len(chain)-1])
	if err != nil {
		t.Fatal(err)
	}
	if syncer.trustedHead.NumberU64() < chain[len(chain)-2].NumberU64() {
		t.Fatalf("trusted chain height mismatch, got %d, want %d", syncer.trustedHead.NumberU64(), chain[len(chain)-2].NumberU64())
	}
	if len(syncer.pendingChains) > 0 {
		t.Fatalf("pending chain number mismatch, got %d, want %d", len(syncer.pendingChains), 0)
	}
}

func TestSynchronizerExtraV3RejectsSameHeightOverwrite(t *testing.T) {
	makeV3Block := func(parentHash common.Hash, num uint64, diff int64, mixByte byte) *types.Block {
		return types.NewBlockWithHeader(&types.Header{
			ParentHash: parentHash,
			Number:     big.NewInt(int64(num)),
			Difficulty: big.NewInt(diff),
			Extra:      []byte{byte(dbftutil.ExtraV3)},
			MixDigest:  common.Hash{mixByte},
			Time:       1_700_000_000 + num*2,
		})
	}

	b60 := makeV3Block(common.Hash{0x59}, 60, 2, 0xaa)
	b61Real := makeV3Block(b60.Hash(), 61, 1, 0xbb)  // lower difficulty (noturn)
	b61Spoof := makeV3Block(b60.Hash(), 61, 2, 0xcc) // higher difficulty spoof at same height

	syncer := New(b60, func(headers []*types.Header) bool { return true }, func(BeaconExtendFn, func(), chan *types.Header) error {
		return nil
	}, func(*types.Block) error { return nil }, memorydb.New())
	defer syncer.Close()

	// Advance latestHead to b61Real (trustedHead stays b60).
	if err := syncer.NotifyNewHead(b61Real); err != nil {
		t.Fatalf("NotifyNewHead(b61Real) failed: %v", err)
	}
	if syncer.latestHead.Hash() != b61Real.Hash() {
		t.Fatalf("expected latestHead=%s, got %s", b61Real.Hash(), syncer.latestHead.Hash())
	}

	// Conflicting same-height ExtraV3 block with higher difficulty must NOT overwrite latestHead.
	if err := syncer.NotifyNewHead(b61Spoof); err != nil {
		t.Fatalf("NotifyNewHead(b61Spoof) returned unexpected error: %v", err)
	}
	if syncer.latestHead.Hash() != b61Real.Hash() {
		t.Fatalf("spoofed same-height ExtraV3 block overwrote latestHead: got %s, want %s", syncer.latestHead.Hash(), b61Real.Hash())
	}
}
