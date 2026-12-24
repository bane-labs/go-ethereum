package miner

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/clique"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/eth/downloader"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/triedb"
)

type mockBackend struct {
	bc     *core.BlockChain
	engine consensus.Engine
}

func NewMockBackend(bc *core.BlockChain, engine consensus.Engine) *mockBackend {
	return &mockBackend{
		bc:     bc,
		engine: engine,
	}
}

func (m *mockBackend) BlockChain() *core.BlockChain {
	return m.bc
}

func (m *mockBackend) Engine() consensus.Engine {
	return m.engine
}

func (m *mockBackend) Synced() bool {
	panic("not implemented")
}

type mockDownloader struct {
	// Event feed for downloader events
	feed  event.FeedOf[downloader.SyncEvent]
	scope event.SubscriptionScope
}

func (d *mockDownloader) SubscribeSyncEvents(ch chan<- downloader.SyncEvent) event.Subscription {
	return d.scope.Track(d.feed.Subscribe(ch))
}

func TestMiner(t *testing.T) {
	t.Parallel()
	miner, dl, cleanup := createMiner(t)
	defer cleanup(false)

	miner.Start()
	waitForMiningState(t, miner, true)
	// Start the downloader
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, false)
	// Stop the downloader and wait for the update loop to run
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncCompleted})
	waitForMiningState(t, miner, true)

	// Subsequent downloader events after a successful DoneEvent should not cause the
	// miner to start or stop. This prevents a security vulnerability
	// that would allow entities to present fake high blocks that would
	// stop mining operations by causing a downloader sync
	// until it was discovered they were invalid, whereon mining would resume.
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, true)

	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncFailed})
	waitForMiningState(t, miner, true)
}

// TestMinerDownloaderFirstFails tests that mining is only
// permitted to run indefinitely once the downloader sees a DoneEvent (success).
// An initial FailedEvent should allow mining to stop on a subsequent
// downloader StartEvent.
func TestMinerDownloaderFirstFails(t *testing.T) {
	t.Parallel()
	miner, dl, cleanup := createMiner(t)
	defer cleanup(false)

	miner.Start()
	waitForMiningState(t, miner, true)
	// Start the downloader
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, false)

	// Stop the downloader and wait for the update loop to run
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncFailed})
	waitForMiningState(t, miner, true)

	// Since the downloader hasn't yet emitted a successful DoneEvent,
	// we expect the miner to stop on next StartEvent.
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, false)

	// Downloader finally succeeds.
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncCompleted})
	waitForMiningState(t, miner, true)

	// Downloader starts again.
	// Since it has achieved a DoneEvent once, we expect miner
	// state to be unchanged.
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, true)

	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncFailed})
	waitForMiningState(t, miner, true)
}

func TestMinerStartStopAfterDownloaderEvents(t *testing.T) {
	t.Parallel()
	miner, dl, cleanup := createMiner(t)
	defer cleanup(false)

	miner.Start()
	waitForMiningState(t, miner, true)
	// Start the downloader
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, false)

	// Downloader finally succeeds.
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncCompleted})
	waitForMiningState(t, miner, true)

	miner.Stop()
	waitForMiningState(t, miner, false)

	miner.Start()
	waitForMiningState(t, miner, true)

	miner.Stop()
	waitForMiningState(t, miner, false)
}

func TestStartWhileDownload(t *testing.T) {
	t.Parallel()
	miner, dl, cleanup := createMiner(t)
	defer cleanup(false)
	waitForMiningState(t, miner, false)
	miner.Start()
	waitForMiningState(t, miner, true)
	// Stop the downloader and wait for the update loop to run
	dl.feed.Send(downloader.SyncEvent{Type: downloader.SyncStarted})
	waitForMiningState(t, miner, false)
	// Starting the miner after the downloader should not work
	miner.Start()
	waitForMiningState(t, miner, false)
}

func TestStartStopMiner(t *testing.T) {
	t.Parallel()
	miner, _, cleanup := createMiner(t)
	defer cleanup(false)
	waitForMiningState(t, miner, false)
	miner.Start()
	waitForMiningState(t, miner, true)
	miner.Stop()
	waitForMiningState(t, miner, false)
}

func TestCloseMiner(t *testing.T) {
	t.Parallel()
	miner, _, cleanup := createMiner(t)
	defer cleanup(true)
	waitForMiningState(t, miner, false)
	miner.Start()
	waitForMiningState(t, miner, true)
	// Terminate the miner and wait for the update loop to run
	miner.Close()
	waitForMiningState(t, miner, false)
}

// waitForMiningState waits until either
// * the desired mining state was reached
// * a timeout was reached which fails the test
func waitForMiningState(t *testing.T, m *Miner, mining bool) {
	t.Helper()

	var state bool
	for i := 0; i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
		if state = m.Mining(); state == mining {
			return
		}
	}
	t.Fatalf("Mining() == %t, want %t", state, mining)
}

func minerTestGenesisBlock(period uint64, gasLimit uint64, faucet common.Address) *core.Genesis {
	config := *params.AllCliqueProtocolChanges
	config.Clique = &params.CliqueConfig{
		Period: period,
		Epoch:  config.Clique.Epoch,
	}

	// Assemble and return the genesis with the precompiles and faucet pre-funded
	return &core.Genesis{
		Config:     &config,
		ExtraData:  append(append(make([]byte, 32), faucet[:]...), make([]byte, crypto.SignatureLength)...),
		GasLimit:   gasLimit,
		BaseFee:    big.NewInt(params.InitialBaseFee),
		Difficulty: big.NewInt(1),
		Alloc: map[common.Address]types.Account{
			common.BytesToAddress([]byte{1}): {Balance: big.NewInt(1)}, // ECRecover
			common.BytesToAddress([]byte{2}): {Balance: big.NewInt(1)}, // SHA256
			common.BytesToAddress([]byte{3}): {Balance: big.NewInt(1)}, // RIPEMD
			common.BytesToAddress([]byte{4}): {Balance: big.NewInt(1)}, // Identity
			common.BytesToAddress([]byte{5}): {Balance: big.NewInt(1)}, // ModExp
			common.BytesToAddress([]byte{6}): {Balance: big.NewInt(1)}, // ECAdd
			common.BytesToAddress([]byte{7}): {Balance: big.NewInt(1)}, // ECScalarMul
			common.BytesToAddress([]byte{8}): {Balance: big.NewInt(1)}, // ECPairing
			common.BytesToAddress([]byte{9}): {Balance: big.NewInt(1)}, // BLAKE2b
			faucet:                           {Balance: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(9))},
		},
	}
}

func createMiner(t *testing.T) (*Miner, *mockDownloader, func(skipMiner bool)) {
	// Init coinbase
	etherbase := common.HexToAddress("123456789")
	// Create chainConfig
	chainDB := rawdb.NewMemoryDatabase()
	triedb := triedb.NewDatabase(chainDB, nil)
	genesis := minerTestGenesisBlock(15, 11_500_000, common.HexToAddress("12345"))
	chainConfig, _, _, err := core.SetupGenesisBlock(chainDB, triedb, genesis)
	if err != nil {
		t.Fatalf("can't create new chain config: %v", err)
	}
	// Create consensus engine
	engine := clique.New(chainConfig.Clique, chainDB)
	// Create Ethereum backend
	bc, err := core.NewBlockChain(chainDB, genesis, engine, nil)
	if err != nil {
		t.Fatalf("can't create new chain %v", err)
	}
	// Create Downloader
	downloader := &mockDownloader{}

	// Create Miner
	backend := NewMockBackend(bc, engine)
	// Create Miner
	shouldPreserve := func(_ *types.Header) bool {
		return false
	}
	miner := New(backend, downloader, &rpc.Client{}, etherbase, shouldPreserve, nil, nil)
	cleanup := func(skipMiner bool) {
		bc.Stop()
		engine.Close()
		if !skipMiner {
			miner.Close()
		}
	}
	return miner, downloader, cleanup
}

type mockNullBlobsEngineAPI struct{}

func (api *mockNullBlobsEngineAPI) GetBlobsV3(_ []common.Hash) (engine.BlobAndProofListV2, error) {
	return nil, nil
}

func (api *mockNullBlobsEngineAPI) GetBlobsV1(_ []common.Hash) (engine.BlobAndProofListV1, error) {
	return nil, nil
}

func TestFetchBlobsNullResponse(t *testing.T) {
	t.Parallel()

	srv := rpc.NewServer()
	if err := srv.RegisterName("engine", &mockNullBlobsEngineAPI{}); err != nil {
		t.Fatalf("failed to register mock engine api: %v", err)
	}
	defer srv.Stop()

	client := rpc.DialInProc(srv)
	defer client.Close()

	hashes := []common.Hash{{0x01}, {0x02}}

	for _, tc := range []struct {
		name      string
		osakaTime *uint64
	}{
		{name: "osaka_getBlobsV3", osakaTime: new(uint64)},
		{name: "pre_osaka_getBlobsV1", osakaTime: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chainDB := rawdb.NewMemoryDatabase()
			tdb := triedb.NewDatabase(chainDB, nil)
			genesis := minerTestGenesisBlock(15, 11_500_000, common.HexToAddress("12345"))
			genesis.Config.OsakaTime = tc.osakaTime
			if tc.osakaTime != nil {
				genesis.Config.ShanghaiTime = new(uint64)
				genesis.Config.CancunTime = new(uint64)
				genesis.Config.PragueTime = new(uint64)
				genesis.Config.BlobScheduleConfig = params.DefaultBlobSchedule
			} else {
				genesis.Config.BPO1Time = nil
				genesis.Config.BPO2Time = nil
				genesis.Config.AmsterdamTime = nil
				genesis.Config.BogotaTime = nil
			}
			chainConfig, _, _, err := core.SetupGenesisBlock(chainDB, tdb, genesis)
			if err != nil {
				t.Fatalf("failed to setup genesis: %v", err)
			}
			eng := clique.New(chainConfig.Clique, chainDB)
			bc, err := core.NewBlockChain(chainDB, genesis, eng, nil)
			if err != nil {
				t.Fatalf("failed to create chain: %v", err)
			}
			defer func() {
				bc.Stop()
				eng.Close()
			}()

			w := &worker{
				ctx:         context.Background(),
				chain:       bc,
				chainConfig: chainConfig,
				rpc:         client,
			}
			bundle, missing := w.fetchBlobs(hashes)
			if bundle != nil {
				t.Fatalf("expected nil bundle on null response, got %+v", bundle)
			}
			if len(missing) != len(hashes) || missing[0] != hashes[0] || missing[1] != hashes[1] {
				t.Fatalf("missing hashes mismatch: have %v, want %v", missing, hashes)
			}
		})
	}
}

func TestMinerPQSidecarPoolAndEvents(t *testing.T) {
	miner, _, cleanup := createMiner(t)
	defer cleanup(false)

	wantHash := common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")
	otherHash := common.HexToHash("0x2222222222222222222222222222222222222222222222222222222222222222")
	miner.pqSidecarFilter = func(hashes []common.Hash) []common.Hash {
		var out []common.Hash
		for _, h := range hashes {
			if h == wantHash {
				out = append(out, h)
			}
		}
		return out
	}

	evCh := make(chan []common.Hash, 4)
	sub := miner.SubscribePQSidecarEvents(evCh)
	defer sub.Unsubscribe()

	sender := common.HexToAddress("0xabc")
	added := miner.NotifyPQSidecars([]*antimev.PQSidecarEntry{
		{Hash: wantHash, Epoch: 1, Sender: sender, Raw: []byte("raw1"), Envelope: &pqtpke.VerifiableEnvelope{}},
		{Hash: otherHash, Epoch: 1, Sender: sender, Raw: []byte("raw2"), Envelope: &pqtpke.VerifiableEnvelope{}},
	})
	if len(added) != 2 {
		t.Fatalf("expected 2 added sidecars, got %d", len(added))
	}
	// Both sidecars must be cached in the pool (needed for mempool/RPC/P2P),
	// while only the filtered missing hash is forwarded to consensus subscribers.
	if !miner.HasPQSidecars([]common.Hash{wantHash, otherHash}) {
		t.Fatal("expected both PQ sidecars to be present in miner cache")
	}
	select {
	case notified := <-evCh:
		if len(notified) != 1 || notified[0] != wantHash {
			t.Fatalf("unexpected notified PQ hashes: %v", notified)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for PQ sidecar event")
	}

	// Evicting removes them from cache.
	miner.RemovePQSidecars([]common.Hash{wantHash})
	if miner.HasPQSidecar(wantHash) {
		t.Fatal("expected wantHash to be removed after RemovePQSidecars")
	}
	if !miner.HasPQSidecar(otherHash) {
		t.Fatal("expected otherHash to remain in cache")
	}
}
