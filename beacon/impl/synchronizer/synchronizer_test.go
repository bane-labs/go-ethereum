package synchronizer

import (
	"math/big"
	"math/rand"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/consensus/dbft/light"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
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
		nc := common.Hash{mixByte}
		extra := make([]byte, dbftutil.HashableExtraV3Len)
		extra[0] = byte(dbftutil.ExtraV3)
		extra[1] = byte(dbftutil.ExtraV3ECDSAScheme)
		copy(extra[2:], nc.Bytes())
		return types.NewBlockWithHeader(&types.Header{
			ParentHash: parentHash,
			Number:     big.NewInt(int64(num)),
			Difficulty: big.NewInt(diff),
			Extra:      extra,
			MixDigest:  nc,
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

	// Set steady state (trustedHead=b60, latestHead=b61Real).
	syncer.Update(b60, b61Real)

	// Conflicting same-height ExtraV3 block with higher difficulty must NOT overwrite latestHead.
	if err := syncer.NotifyNewHead(b61Spoof); err != nil {
		t.Fatalf("NotifyNewHead(b61Spoof) returned unexpected error: %v", err)
	}
	if syncer.latestHead.Hash() != b61Real.Hash() {
		t.Fatalf("spoofed same-height ExtraV3 block overwrote latestHead: got %s, want %s", syncer.latestHead.Hash(), b61Real.Hash())
	}
}

func TestSynchronizerExtraV3RejectsForgedExtension(t *testing.T) {
	const n = 4
	// Build a real 4-validator ExtraV3 chain h59(V2) -> h60 -> h61 -> h62.
	keys := make([]common.Address, n)
	privKeys := make([]struct {
		addr common.Address
		priv []byte
	}, n)
	for i := 0; i < n; i++ {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		privKeys[i].addr = crypto.PubkeyToAddress(k.PublicKey)
		privKeys[i].priv = crypto.FromECDSA(k)
	}
	slices.SortFunc(privKeys, func(a, b struct {
		addr common.Address
		priv []byte
	}) int {
		return a.addr.Cmp(b.addr)
	})
	for i := 0; i < n; i++ {
		keys[i] = privKeys[i].addr
	}
	realNC := dbftutil.GetNextConsensusHash(keys)

	signReal := func(h *types.Header) []byte {
		hash := dbft.HonestSealHashV0(h).Bytes()
		buf := dbftutil.FlattenAddresses(keys)
		for i := 0; i < 3; i++ {
			k, err := crypto.ToECDSA(privKeys[i].priv)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := crypto.Sign(hash, k)
			if err != nil {
				t.Fatal(err)
			}
			buf = append(buf, sig...)
		}
		return buf
	}
	makeV3 := func(parent *types.Header, num int64, nc common.Hash, lastCommit []byte) *types.Block {
		extra := make([]byte, dbftutil.HashableExtraV3Len+len(lastCommit))
		extra[0] = byte(dbftutil.ExtraV3)
		extra[1] = byte(dbftutil.ExtraV3ECDSAScheme)
		copy(extra[2:dbftutil.HashableExtraV3Len], nc.Bytes())
		copy(extra[dbftutil.HashableExtraV3Len:], lastCommit)
		return types.NewBlockWithHeader(&types.Header{
			ParentHash: parent.Hash(),
			UncleHash:  types.EmptyUncleHash,
			Difficulty: big.NewInt(2),
			Number:     big.NewInt(num),
			GasLimit:   30_000_000,
			Time:       parent.Time + 2,
			Extra:      extra,
			MixDigest:  nc,
		})
	}

	extra59 := make([]byte, dbftutil.HashableExtraV1Len)
	extra59[0] = byte(dbftutil.ExtraV2)
	extra59[1] = byte(dbftutil.ExtraV1ThresholdScheme)
	copy(extra59[2:], realNC.Bytes())
	b59 := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(59),
		Time:   1_700_000_000,
		Extra:  extra59,
	})
	b60 := makeV3(b59.Header(), 60, realNC, nil)
	b61 := makeV3(b60.Header(), 61, realNC, signReal(b60.Header()))
	b62 := makeV3(b61.Header(), 62, realNC, signReal(b61.Header()))

	// Attacker with zero validator keys creates self-signed fake61 -> fake62 -> fake63 on top of b60.
	attackerKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	attackerAddr := crypto.PubkeyToAddress(attackerKey.PublicKey)
	attackerNC := dbftutil.GetNextConsensusHash([]common.Address{attackerAddr})
	signAttacker := func(h *types.Header) []byte {
		sig, err := crypto.Sign(dbft.HonestSealHashV0(h).Bytes(), attackerKey)
		if err != nil {
			t.Fatal(err)
		}
		return append(attackerAddr.Bytes(), sig...)
	}
	// Even reusing the real LastCommit(b60) inside fake61 must fail because fake62 is not signed by realNC.
	fake61 := makeV3(b60.Header(), 61, attackerNC, signReal(b60.Header()))
	fake62 := makeV3(fake61.Header(), 62, attackerNC, signAttacker(fake61.Header()))
	fake63 := makeV3(fake62.Header(), 63, attackerNC, signAttacker(fake62.Header()))

	syncer := New(b60, light.VerifyHeaders, func(BeaconExtendFn, func(), chan *types.Header) error {
		return nil
	}, func(*types.Block) error { return nil }, memorydb.New())
	defer syncer.Close()

	// Attack 1 (NotifyNewHead at trustedHead == latestHead == b60):
	// Single fake61 must NOT advance latestHead or trustedHead.
	if err := syncer.NotifyNewHead(fake61); err != nil {
		t.Fatalf("unexpected error buffering fake61: %v", err)
	}
	if syncer.trustedHead.Hash() != b60.Hash() || syncer.latestHead.Hash() != b60.Hash() {
		t.Fatalf("fake61 prematurely advanced heads: trusted=%s latest=%s", syncer.trustedHead.Hash(), syncer.latestHead.Hash())
	}
	// fake62 extending fake61 must be rejected against b60's real NextConsensus.
	if err := syncer.NotifyNewHead(fake62); err == nil {
		t.Fatalf("expected NotifyNewHead(fake62) to fail verification")
	}
	if syncer.trustedHead.Hash() != b60.Hash() || syncer.latestHead.Hash() != b60.Hash() {
		t.Fatalf("forged chain corrupted heads: trusted=%s latest=%s", syncer.trustedHead.Hash(), syncer.latestHead.Hash())
	}

	// Attack 2 (BeaconExtend): pre-populate pendingChains[b60] with forged [fake61, fake62, fake63],
	// then call BeaconExtend with real [b59, b60, b61]. Synchronizer must NOT adopt fake62/fake63.
	syncer2 := New(b59, light.VerifyHeaders, func(BeaconExtendFn, func(), chan *types.Header) error {
		return nil
	}, func(*types.Block) error { return nil }, memorydb.New())
	defer syncer2.Close()
	_ = syncer2.NotifyNewHead(fake61)
	_ = syncer2.NotifyNewHead(fake62)
	_ = syncer2.NotifyNewHead(fake63)
	linked, err := syncer2.BeaconExtend([]*types.Header{b59.Header(), b60.Header(), b61.Header()}, b60, b61, false)
	if err != nil {
		t.Fatalf("BeaconExtend failed: %v", err)
	}
	if linked {
		t.Fatalf("BeaconExtend must not link forged pending chain")
	}
	if syncer2.trustedHead.Hash() != b60.Hash() || syncer2.latestHead.Hash() != b61.Hash() {
		t.Fatalf("BeaconExtend corrupted heads: trusted=%s latest=%s", syncer2.trustedHead.Hash(), syncer2.latestHead.Hash())
	}

	// Positive path: honest b61 -> b62 extending trusted b60 succeeds and certifies b61.
	if err := syncer.NotifyNewHead(b61); err != nil {
		t.Fatalf("NotifyNewHead(b61) failed: %v", err)
	}
	if err := syncer.NotifyNewHead(b62); err != nil {
		t.Fatalf("NotifyNewHead(b62) failed: %v", err)
	}
	if syncer.trustedHead.Hash() != b61.Hash() || syncer.latestHead.Hash() != b62.Hash() {
		t.Fatalf("honest ExtraV3 extension failed: trusted=%s latest=%s", syncer.trustedHead.Hash(), syncer.latestHead.Hash())
	}

	// Attack 3 (BeaconExtend must NEVER dispatch uncertified ExtraV3 latestHead to ForceBlock):
	var dispatched []*types.Block
	syncer3 := New(b59, light.VerifyHeaders, func(BeaconExtendFn, func(), chan *types.Header) error {
		return nil
	}, func(b *types.Block) error {
		dispatched = append(dispatched, b)
		return nil
	}, memorydb.New())
	defer syncer3.Close()
	if _, err := syncer3.BeaconExtend([]*types.Header{b59.Header(), b60.Header(), fake61.Header()}, b60, fake61, true); err != nil {
		t.Fatalf("BeaconExtend(fake61) failed: %v", err)
	}
	if len(dispatched) != 1 || dispatched[0].Hash() != b60.Hash() {
		t.Fatalf("BeaconExtend must dispatch certified trustedHead b60 only, got %v", dispatched)
	}

	// Attack 4 (Uncertified ExtraV3 tip lock-out defeated — in-order: fake61 -> b61 -> b62):
	// Even though fake61 occupies latestHead, honest b61 is retained and certified by b62's LastCommit.
	if err := syncer3.NotifyNewHead(b61); err != nil {
		t.Fatalf("NotifyNewHead(b61) after fake61 failed: %v", err)
	}
	if syncer3.latestHead.Hash() != fake61.Hash() {
		t.Fatalf("b61 should not prematurely overwrite latestHead before b62 certifies it")
	}
	if err := syncer3.NotifyNewHead(b62); err != nil {
		t.Fatalf("NotifyNewHead(b62) certifying alternative b61 failed: %v", err)
	}
	if syncer3.trustedHead.Hash() != b61.Hash() || syncer3.latestHead.Hash() != b62.Hash() {
		t.Fatalf("failed to recover from spoofed tip fake61: trusted=%s latest=%s", syncer3.trustedHead.Hash(), syncer3.latestHead.Hash())
	}
	if len(dispatched) != 2 || dispatched[1].Hash() != b61.Hash() {
		t.Fatalf("expected certified b61 dispatched after b62, got %v", dispatched)
	}

	// Attack 5 (Uncertified ExtraV3 tip lock-out defeated — out-of-order: fake61 -> b62 -> b61):
	var dispatchedOOB []*types.Block
	syncer4 := New(b59, light.VerifyHeaders, func(BeaconExtendFn, func(), chan *types.Header) error {
		return nil
	}, func(b *types.Block) error {
		dispatchedOOB = append(dispatchedOOB, b)
		return nil
	}, memorydb.New())
	defer syncer4.Close()
	syncer4.Update(b60, fake61)
	if err := syncer4.NotifyNewHead(b62); err != nil {
		t.Fatalf("NotifyNewHead(b62) out-of-order failed: %v", err)
	}
	if err := syncer4.NotifyNewHead(b61); err != nil {
		t.Fatalf("NotifyNewHead(b61) out-of-order failed: %v", err)
	}
	if syncer4.trustedHead.Hash() != b61.Hash() || syncer4.latestHead.Hash() != b62.Hash() {
		t.Fatalf("out-of-order recovery from fake61 failed: trusted=%s latest=%s", syncer4.trustedHead.Hash(), syncer4.latestHead.Hash())
	}
	if len(dispatchedOOB) != 1 || dispatchedOOB[0].Hash() != b61.Hash() {
		t.Fatalf("expected certified b61 dispatched out-of-order, got %v", dispatchedOOB)
	}
}
