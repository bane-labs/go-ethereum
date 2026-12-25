package txpool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/holiman/uint256"
)

func TestValidateTransactionWithState_PQEnvelopeHook(t *testing.T) {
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
	// Configure Policy maxEnvelopeGasLimit = 1,000,000, envelopeFee = 0, minGasTipCap = 0, baseFee = 0.
	statedb.SetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMaxEnvelopeGasLimitStateHash(), common.BigToHash(big.NewInt(1_000_000)))

	txData := (antimev.EnvelopeV2Header{
		Epoch:       1,
		GasLimit:    50000,
		InnerTxHash: common.HexToHash("0x1111"),
		SidecarHash: common.HexToHash("0x2222"),
		Ciphertext:  make([]byte, antimev.EnvelopeV2GCMTagLen),
	}).Encode()
	signer := types.LatestSignerForChainID(big.NewInt(1))
	tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
		ChainID:   big.NewInt(1),
		Nonce:     0,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       80000,
		To:        &systemcontracts.GovernanceRewardProxyHash,
		Value:     big.NewInt(0),
		Data:      txData,
	})
	if err != nil {
		t.Fatal(err)
	}

	baseOpts := func(pqCheck func(*types.Transaction, common.Address) error) *ValidationOptionsWithState {
		return &ValidationOptionsWithState{
			State:               statedb,
			ExistingExpenditure: func(common.Address) *big.Int { return new(big.Int) },
			ExistingCost:        func(common.Address, uint64) *big.Int { return nil },
			ValidatePQEnvelope:  pqCheck,
		}
	}

	// Fail closed when KeyManagementV2.roundNumber (slot 0) is 0.
	err = ValidateTransactionWithState(tx, signer, baseOpts(func(*types.Transaction, common.Address) error {
		t.Fatal("validator must not be called when roundNumber == 0")
		return nil
	}))
	if !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("round 0 expected ErrPQEpochRotation, got %v", err)
	}

	// Mismatched epoch must be rejected before calling validator.
	statedb.SetState(systemcontracts.KeyManagementProxyHash, common.Hash{}, common.BigToHash(big.NewInt(2)))
	err = ValidateTransactionWithState(tx, signer, baseOpts(func(*types.Transaction, common.Address) error {
		t.Fatal("validator must not be called on mismatched epoch")
		return nil
	}))
	if !errors.Is(err, antimev.ErrPQEpochRotation) {
		t.Fatalf("epoch mismatch expected ErrPQEpochRotation, got %v", err)
	}

	// Set KeyManagementV2.roundNumber (slot 0) = 1 matching tx epoch.
	statedb.SetState(systemcontracts.KeyManagementProxyHash, common.Hash{}, common.BigToHash(big.NewInt(1)))

	// Missing sidecar must be rejected.
	err = ValidateTransactionWithState(tx, signer, baseOpts(func(*types.Transaction, common.Address) error {
		return antimev.ErrPQSidecarNotFound
	}))
	if !errors.Is(err, antimev.ErrPQSidecarNotFound) {
		t.Fatalf("expected ErrPQSidecarNotFound, got %v", err)
	}

	// Valid sidecar passes.
	err = ValidateTransactionWithState(tx, signer, baseOpts(func(gotTx *types.Transaction, gotFrom common.Address) error {
		if gotFrom != sender || !antimev.IsEnvelopeV2(gotTx) {
			return errors.New("unexpected arguments")
		}
		return nil
	}))
	if err != nil {
		t.Fatalf("expected valid PQ envelope to pass, got %v", err)
	}
}
