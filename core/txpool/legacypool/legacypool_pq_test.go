package legacypool

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

func TestLegacyPoolEvictsStaleAndExpiredPQEnvelopes(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabase(triedb.NewDatabase(rawdb.NewMemoryDatabase(), nil), nil))
	if err != nil {
		t.Fatal(err)
	}
	statedb.SetBalance(sender, uint256.NewInt(1e18), 0)
	statedb.SetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMaxEnvelopeGasLimitStateHash(), common.BigToHash(big.NewInt(1_000_000)))
	statedb.SetState(systemcontracts.KeyManagementProxyHash, common.Hash{}, common.BigToHash(big.NewInt(3)))

	cfg := *params.TestChainConfig
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(0)
	cfg.NeoXPQAMEVBlock = big.NewInt(0)
	blockchain := newTestBlockChain(&cfg, 10_000_000, statedb, nil)
	head := blockchain.CurrentBlock()
	head.BaseFee = big.NewInt(1_000_000_000)

	pool := New(testTxPoolConfig, blockchain)
	if err := pool.Init(testTxPoolConfig.PriceLimit, head, newReserver()); err != nil {
		t.Fatalf("pool.Init: %v", err)
	}
	defer pool.Close()

	activeSidecars := map[common.Hash]bool{}
	pool.SetPQEnvelopeValidator(func(tx *types.Transaction, from common.Address) error {
		hdr, err := antimev.DecodeEnvelopeV2(tx)
		if err != nil {
			return err
		}
		if !activeSidecars[hdr.SidecarHash] {
			return antimev.ErrPQSidecarNotFound
		}
		return nil
	})
	pool.SetPQSidecarChecker(func(h common.Hash) bool {
		return activeSidecars[h]
	})

	signer := types.LatestSigner(&cfg)
	makePQEnv := func(nonce uint64, epoch uint32, sidecarHash common.Hash) *types.Transaction {
		hdr := antimev.EnvelopeV2Header{
			Epoch:       epoch,
			GasLimit:    50000,
			InnerTxHash: common.HexToHash("0x1111"),
			SidecarHash: sidecarHash,
			Ciphertext:  make([]byte, antimev.EnvelopeV2GCMTagLen),
		}
		tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
			ChainID:   cfg.ChainID,
			Nonce:     nonce,
			GasTipCap: big.NewInt(1_000_000_000),
			GasFeeCap: big.NewInt(2_000_000_000),
			Gas:       80000,
			To:        &systemcontracts.GovernanceRewardProxyHash,
			Value:     big.NewInt(0),
			Data:      hdr.Encode(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	makeNormalTx := func(nonce uint64) *types.Transaction {
		to := common.HexToAddress("0x1234")
		tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
			ChainID:   cfg.ChainID,
			Nonce:     nonce,
			GasTipCap: big.NewInt(1_000_000_000),
			GasFeeCap: big.NewInt(2_000_000_000),
			Gas:       21000,
			To:        &to,
			Value:     big.NewInt(1),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}

	// 1. Admit epoch-3 V2 envelope (nonce 0) + subsequent normal tx (nonce 1).
	scHash1 := common.HexToHash("0xaaaa")
	activeSidecars[scHash1] = true
	envTx1 := makePQEnv(0, 3, scHash1)
	normalTx := makeNormalTx(1)
	errs := pool.Add([]*types.Transaction{envTx1, normalTx}, true)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Add tx %d failed: %v", i, err)
		}
	}
	pending, queued := pool.Stats()
	if pending != 2 || queued != 0 {
		t.Fatalf("expected pending=2 queued=0, got pending=%d queued=%d", pending, queued)
	}

	// 2. Rotate PQ round 3 -> 4 and trigger reset: envTx1 must be evicted and normalTx demoted to queue.
	statedb.SetState(systemcontracts.KeyManagementProxyHash, common.Hash{}, common.BigToHash(big.NewInt(4)))
	<-pool.requestReset(nil, head)
	pending, queued = pool.Stats()
	if pending != 0 || queued != 1 {
		t.Fatalf("after epoch rotation expected pending=0 queued=1, got pending=%d queued=%d", pending, queued)
	}
	if pool.Has(envTx1.Hash()) {
		t.Fatal("stale epoch-3 V2 PQ envelope was not evicted")
	}

	// 3. Admit epoch-4 V2 envelope (nonce 0), then expire its sidecar and trigger reset: must be evicted.
	scHash2 := common.HexToHash("0xbbbb")
	activeSidecars[scHash2] = true
	envTx2 := makePQEnv(0, 4, scHash2)
	if errs := pool.Add([]*types.Transaction{envTx2}, true); errs[0] != nil {
		t.Fatalf("Add envTx2 failed: %v", errs[0])
	}
	pending, queued = pool.Stats()
	if pending != 2 || queued != 0 {
		t.Fatalf("expected pending=2 queued=0 after envTx2 promoted normalTx, got pending=%d queued=%d", pending, queued)
	}

	delete(activeSidecars, scHash2)
	<-pool.requestReset(nil, head)
	pending, queued = pool.Stats()
	if pending != 0 || queued != 1 {
		t.Fatalf("after sidecar expiry expected pending=0 queued=1, got pending=%d queued=%d", pending, queued)
	}
	if pool.Has(envTx2.Hash()) {
		t.Fatal("expired-sidecar V2 PQ envelope was not evicted")
	}
}
