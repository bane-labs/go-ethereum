package miner

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func TestMinerSkipsOrphanedV2PQEnvelope(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(0)
	cfg.NeoXPQAMEVBlock = big.NewInt(0)

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	statedb.SetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMaxEnvelopesPerBlockStateHash(), common.BigToHash(big.NewInt(10)))

	signer := types.LatestSigner(&cfg)
	hdr := antimev.EnvelopeV2Header{
		Epoch:       1,
		SidecarHash: common.HexToHash("0xbeef"),
		InnerTxHash: common.HexToHash("0x1234"),
		GasLimit:    21000,
		Ciphertext:  make([]byte, antimev.EnvelopeV2GCMTagLen),
	}
	tx, err := types.SignTx(types.NewTransaction(
		0,
		systemcontracts.GovernanceRewardProxyHash,
		big.NewInt(0),
		100_000,
		big.NewInt(1_000_000_000),
		hdr.Encode(),
	), signer, key)
	if err != nil {
		t.Fatalf("sign tx: %v", err)
	}

	var gotFrom common.Address
	m := &Miner{
		chainConfig: &cfg,
	}
	m.SetPQEnvelopeValidator(func(candidate *types.Transaction, from common.Address) error {
		gotFrom = from
		return antimev.ErrPQSidecarNotFound
	})

	env := &environment{
		signer:  signer,
		state:   statedb,
		pqRound: 1,
		gasPool: core.NewGasPool(10_000_000),
		header:  &types.Header{Number: big.NewInt(1), GasLimit: 10_000_000},
		bal:     bal.NewConstructionBlockAccessList(),
	}

	err = m.commitTransaction(context.Background(), env, tx)
	if !errors.Is(err, antimev.ErrPQSidecarNotFound) {
		t.Fatalf("expected ErrPQSidecarNotFound, got %v", err)
	}
	if gotFrom != sender {
		t.Fatalf("validator sender mismatch: got %s, want %s", gotFrom, sender)
	}
	if len(env.txs) != 0 || env.ecount != 0 {
		t.Fatalf("orphaned V2 PQ envelope should not be included in block env (txs=%d, ecount=%d)", len(env.txs), env.ecount)
	}
}

func TestMinerPQEnvelopeEpochWindow(t *testing.T) {
	cfg := *params.TestChainConfig
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(0)
	cfg.NeoXPQAMEVBlock = big.NewInt(0)

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer := types.LatestSigner(&cfg)

	makeEnvTx := func(nonce uint64, epoch uint32) *types.Transaction {
		hdr := antimev.EnvelopeV2Header{
			Epoch:       epoch,
			SidecarHash: common.HexToHash("0xbeef"),
			InnerTxHash: common.HexToHash("0x1234"),
			GasLimit:    21000,
			Ciphertext:  make([]byte, antimev.EnvelopeV2GCMTagLen),
		}
		tx, err := types.SignTx(types.NewTransaction(
			nonce,
			systemcontracts.GovernanceRewardProxyHash,
			big.NewInt(0),
			100_000,
			big.NewInt(1_000_000_000),
			hdr.Encode(),
		), signer, key)
		if err != nil {
			t.Fatalf("sign tx: %v", err)
		}
		return tx
	}

	m := &Miner{chainConfig: &cfg}
	// Validator returns a sentinel error so we can verify whether commitTransaction
	// passed the epoch window check (reached validator) vs rejected by epoch window.
	errReachedValidator := errors.New("reached sidecar validator")
	m.SetPQEnvelopeValidator(func(*types.Transaction, common.Address) error {
		return errReachedValidator
	})

	statedb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("new state: %v", err)
	}
	statedb.SetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMaxEnvelopesPerBlockStateHash(), common.BigToHash(big.NewInt(10)))
	// Simulate an epoch-boundary block where parent state had roundNumber = 5
	// (snapshotted into env.pqRound before PreExecution) and onPersistV3 then
	// advanced env.state slot 0 to 6. Miner must still pack round 5 to match dBFT.
	statedb.SetState(systemcontracts.KeyManagementProxyHash, common.Hash{}, common.BigToHash(big.NewInt(6)))

	env := &environment{
		signer:  signer,
		state:   statedb,
		pqRound: 5,
		gasPool: core.NewGasPool(10_000_000),
		header:  &types.Header{Number: big.NewInt(100), GasLimit: 10_000_000},
		bal:     bal.NewConstructionBlockAccessList(),
	}

	// Only parent-state current round (5) must pass the epoch check.
	if err := m.commitTransaction(context.Background(), env, makeEnvTx(0, 5)); !errors.Is(err, errReachedValidator) {
		t.Fatalf("epoch 5 (currentRound) expected to reach validator, got %v", err)
	}
	// Previous round (4), stale round (3), and post-onPersistV3 next round (6) must be skipped.
	if err := m.commitTransaction(context.Background(), env, makeEnvTx(1, 4)); !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("epoch 4 (previous round) expected ErrPQEpochRotation, got %v", err)
	}
	if err := m.commitTransaction(context.Background(), env, makeEnvTx(2, 3)); !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("epoch 3 (stale) expected ErrPQEpochRotation, got %v", err)
	}
	if err := m.commitTransaction(context.Background(), env, makeEnvTx(3, 6)); !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("epoch 6 (premature) expected ErrPQEpochRotation, got %v", err)
	}

	// Fail closed when parent-state roundNumber is 0 (no active PQ committee yet).
	env.pqRound = 0
	if err := m.commitTransaction(context.Background(), env, makeEnvTx(4, 1)); !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("pqRound 0 expected ErrPQEpochRotation, got %v", err)
	}
}
