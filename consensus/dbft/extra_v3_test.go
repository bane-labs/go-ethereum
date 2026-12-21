package dbft

import (
	"crypto/ecdsa"
	"encoding/binary"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/stretchr/testify/require"
)

type mockExtraV3ChainReader struct {
	ChainHeaderReader
	cfg     *params.ChainConfig
	byHash  map[common.Hash]*types.Header
	byNum   map[uint64]*types.Header
	current *types.Header
}

func (m *mockExtraV3ChainReader) Config() *params.ChainConfig { return m.cfg }
func (m *mockExtraV3ChainReader) CurrentHeader() *types.Header {
	return m.current
}
func (m *mockExtraV3ChainReader) GetHeader(hash common.Hash, number uint64) *types.Header {
	h := m.byHash[hash]
	if h != nil && h.Number.Uint64() == number {
		return h
	}
	return nil
}
func (m *mockExtraV3ChainReader) GetHeaderByNumber(number uint64) *types.Header {
	return m.byNum[number]
}
func (m *mockExtraV3ChainReader) GetHeaderByHash(hash common.Hash) *types.Header {
	return m.byHash[hash]
}
func (m *mockExtraV3ChainReader) GetTd(hash common.Hash, number uint64) *big.Int {
	return big.NewInt(0)
}

func (m *mockExtraV3ChainReader) add(h *types.Header) {
	m.byHash[h.Hash()] = h
	m.byNum[h.Number.Uint64()] = h
	m.current = h
}

var _ consensus.ChainHeaderReader = (*mockExtraV3ChainReader)(nil)

type validatorKey struct {
	priv *ecdsa.PrivateKey
	addr common.Address
}

func makeSortedValidators(t *testing.T, n int) ([]validatorKey, []common.Address) {
	t.Helper()
	vals := make([]validatorKey, n)
	for i := 0; i < n; i++ {
		priv, err := crypto.GenerateKey()
		require.NoError(t, err)
		vals[i] = validatorKey{
			priv: priv,
			addr: crypto.PubkeyToAddress(priv.PublicKey),
		}
	}
	slices.SortFunc(vals, func(a, b validatorKey) int {
		return a.addr.Cmp(b.addr)
	})
	addrs := make([]common.Address, n)
	for i, v := range vals {
		addrs[i] = v.addr
	}
	return vals, addrs
}

func buildECDSAWitness(t *testing.T, header *types.Header, vals []validatorKey, signerIndices []int) []byte {
	t.Helper()
	addrs := make([]common.Address, len(vals))
	for i, v := range vals {
		addrs[i] = v.addr
	}
	sealHash := HonestSealHashV0(header).Bytes()
	res := dbftutil.FlattenAddresses(addrs)
	for _, idx := range signerIndices {
		sig, err := crypto.Sign(sealHash, vals[idx].priv)
		require.NoError(t, err)
		res = append(res, sig...)
	}
	return res
}

func makeExtraV3Header(parent *types.Header, num uint64, coinbase common.Address, nextConsensus common.Hash, lastCommit []byte, primary byte) *types.Header {
	extra := append([]byte{byte(dbftutil.ExtraV3)}, lastCommit...)

	var nonce types.BlockNonce
	binary.BigEndian.PutUint64(nonce[:], uint64(primary))

	diff := diffNoTurn
	if num%7 == uint64(primary) {
		diff = diffInTurn
	}
	return &types.Header{
		ParentHash: parent.Hash(),
		UncleHash:  types.EmptyUncleHash,
		Coinbase:   coinbase,
		Difficulty: new(big.Int).Set(diff),
		Number:     big.NewInt(int64(num)),
		GasLimit:   30_000_000,
		GasUsed:    0,
		Time:       parent.Time + 2,
		Extra:      extra,
		MixDigest:  nextConsensus,
		Nonce:      nonce,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
}

func TestExtraV3DeterministicBlockHashAndLastCommit(t *testing.T) {
	const (
		n         = 7
		forkBlock = 60
	)
	vals, addrs := makeSortedValidators(t, n)
	nextConsensus := dbftutil.GetNextConsensusHash(addrs)
	coinbase := common.HexToAddress("0x1212000000000000000000000000000000000003")

	now := uint64(time.Now().Unix())
	forkTime := now - 29
	cfg := &params.ChainConfig{
		ChainID:             big.NewInt(12345),
		HomesteadBlock:      big.NewInt(0),
		EIP150Block:         big.NewInt(0),
		EIP155Block:         big.NewInt(0),
		EIP158Block:         big.NewInt(0),
		ByzantiumBlock:      big.NewInt(0),
		ConstantinopleBlock: big.NewInt(0),
		PetersburgBlock:     big.NewInt(0),
		IstanbulBlock:       big.NewInt(0),
		BerlinBlock:         big.NewInt(0),
		LondonBlock:         big.NewInt(0),
		NeoXDKGBlock:        big.NewInt(0),
		NeoXAMEVBlock:       big.NewInt(15),
		NeoXEthSigBlock:     big.NewInt(15),
		NeoXPQAMEVTime:      &forkTime,
		DBFT: &params.DBFTConfig{
			SecondsPerBlock:   2,
			StandByValidators: addrs,
			Coinbase:          coinbase,
		},
	}

	db := rawdb.NewMemoryDatabase()
	engine, err := New(cfg, db)
	require.NoError(t, err)

	chain := &mockExtraV3ChainReader{
		cfg:    cfg,
		byHash: make(map[common.Hash]*types.Header),
		byNum:  make(map[uint64]*types.Header),
	}

	// Block 59: ExtraV2 pre-fork parent carrying backup ECDSA NextConsensus in Extra[2:34].
	extra59 := make([]byte, dbftutil.HashableExtraV1Len)
	extra59[0] = byte(dbftutil.ExtraV2)
	extra59[1] = byte(dbftutil.ExtraV1ThresholdScheme)
	copy(extra59[2:2+common.HashLength], nextConsensus.Bytes())
	h59 := &types.Header{
		ParentHash: common.Hash{0x58},
		UncleHash:  types.EmptyUncleHash,
		Coinbase:   coinbase,
		Difficulty: new(big.Int).Set(diffInTurn),
		Number:     big.NewInt(forkBlock - 1),
		GasLimit:   30_000_000,
		Time:       now - 30,
		Extra:      extra59,
		MixDigest:  common.Hash{},
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	chain.add(h59)

	// Block 60: ExtraV3 transition block (LastCommit must be empty because parent 59 is ExtraV2).
	h60 := makeExtraV3Header(h59, forkBlock, coinbase, nextConsensus, nil, byte(forkBlock%n))
	require.NoError(t, engine.VerifyHeader(chain, h60))
	chain.add(h60)

	// Two validators receive DIFFERENT 5-of-7 ECDSA Commit subsets for block 60.
	witness60A := buildECDSAWitness(t, h60, vals, []int{0, 1, 2, 3, 4})
	witness60B := buildECDSAWitness(t, h60, vals, []int{2, 3, 4, 5, 6})
	require.NotEqual(t, witness60A, witness60B)

	block60A := types.NewBlockWithHeader(h60).WithCommitWitness(witness60A)
	block60B := types.NewBlockWithHeader(h60).WithCommitWitness(witness60B)
	// Core invariant: BlockHash(H) is 100% deterministic regardless of Commit subset.
	require.Equal(t, block60A.Hash(), block60B.Hash())
	require.NoError(t, engine.VerifyCommitWitness(chain, h60, witness60A))
	require.NoError(t, engine.VerifyCommitWitness(chain, h60, witness60B))

	// Persistence across restart: a fresh DBFT instance using the same DB recovers CommitWitness(60).
	engine.SaveCommitWitness(h60.Hash(), witness60A)
	engineRestarted, err := New(cfg, db)
	require.NoError(t, err)
	require.Equal(t, witness60A, engineRestarted.GetCommitWitness(h60.Hash()))

	// Block 61: ExtraV3 carrying LastCommit(60) = witness60A.
	h61 := makeExtraV3Header(h60, forkBlock+1, coinbase, nextConsensus, witness60A, byte((forkBlock+1)%n))
	require.NoError(t, engine.VerifyHeader(chain, h61))
	chain.add(h61)

	// Block 62: ExtraV3 carrying LastCommit(61) signed by a different 5-of-7 subset.
	witness61 := buildECDSAWitness(t, h61, vals, []int{1, 2, 4, 5, 6})
	require.NoError(t, engine.VerifyCommitWitness(chain, h61, witness61))
	h62 := makeExtraV3Header(h61, forkBlock+2, coinbase, nextConsensus, witness61, byte((forkBlock+2)%n))
	require.NoError(t, engine.VerifyHeader(chain, h62))

	// Batch verification via VerifyHeaders([h60, h61, h62]).
	_, results := engine.VerifyHeaders(chain, []*types.Header{h60, h61, h62})
	for i := 0; i < 3; i++ {
		require.NoError(t, <-results, "batch header %d failed", i)
	}

	// Negative 1: Non-empty LastCommit on transition block 60 must be rejected.
	h60BadExtra := makeExtraV3Header(h59, forkBlock, coinbase, nextConsensus, witness60A, byte(forkBlock%n))
	require.Error(t, engine.VerifyHeader(chain, h60BadExtra))

	// Negative 2: Empty LastCommit on block 61 (whose parent 60 is ExtraV3) must be rejected.
	h61Empty := makeExtraV3Header(h60, forkBlock+1, coinbase, nextConsensus, nil, byte((forkBlock+1)%n))
	require.Error(t, engine.VerifyHeader(chain, h61Empty))

	// Negative 3: Tampered LastCommit signature byte must be rejected.
	badWitness := slices.Clone(witness60A)
	badWitness[len(badWitness)-10] ^= 0xff
	h61BadSig := makeExtraV3Header(h60, forkBlock+1, coinbase, nextConsensus, badWitness, byte((forkBlock+1)%n))
	require.Error(t, engine.VerifyHeader(chain, h61BadSig))

	// Negative 4: Tampered off-header CommitWitness must be rejected.
	require.Error(t, engine.VerifyCommitWitness(chain, h60, badWitness))

	// Negative 5: Valid signatures by an unauthorized validator set must be rejected.
	rogueVals, _ := makeSortedValidators(t, n)
	rogueWitness := buildECDSAWitness(t, h60, rogueVals, []int{0, 1, 2, 3, 4})
	require.Error(t, engine.VerifyCommitWitness(chain, h60, rogueWitness))
	h61Rogue := makeExtraV3Header(h60, forkBlock+1, coinbase, nextConsensus, rogueWitness, byte((forkBlock+1)%n))
	require.Error(t, engine.VerifyHeader(chain, h61Rogue))

	// Negative 6: Empty MixDigest on ExtraV3 must be rejected.
	h61BadMix := types.CopyHeader(h61)
	h61BadMix.MixDigest = common.Hash{}
	require.Error(t, engine.VerifyHeader(chain, h61BadMix))

	// Helper methods (Primary, Validators, Signers) on ExtraV3 header using CommitWitness.
	primary, err := engineRestarted.Primary(h60)
	require.NoError(t, err)
	require.Equal(t, addrs[h60.Primary()], primary)
	gotVals, err := engineRestarted.Validators(h60)
	require.NoError(t, err)
	require.Equal(t, addrs, gotVals)
	gotSigners, err := engineRestarted.Signers(h60)
	require.NoError(t, err)
	require.Len(t, gotSigners, 5)
	for i, idx := range []int{0, 1, 2, 3, 4} {
		require.Equal(t, addrs[idx], gotSigners[i])
	}

	// Primary catch-up fetch: fresh engine with empty DB retrieves CommitWitness(60)
	// via WithFetchCommitWitness, rejecting forged witness and persisting valid one.
	engineFresh, err := New(cfg, rawdb.NewMemoryDatabase())
	require.NoError(t, err)
	engineFresh.chain = chain
	// First return forged witness -> must be rejected and not persisted.
	engineFresh.WithFetchCommitWitness(func(hash common.Hash, verify func([]byte) bool) []byte {
		require.Equal(t, h60.Hash(), hash)
		require.False(t, verify(badWitness))
		return badWitness
	})
	require.Nil(t, engineFresh.fetchParentCommitWitness(h60))
	require.Nil(t, engineFresh.GetCommitWitness(h60.Hash()))

	// Now return valid witness -> must be verified, returned, and persisted.
	engineFresh.WithFetchCommitWitness(func(hash common.Hash, verify func([]byte) bool) []byte {
		require.Equal(t, h60.Hash(), hash)
		require.True(t, verify(witness60B))
		return witness60B
	})
	require.Equal(t, witness60B, engineFresh.fetchParentCommitWitness(h60))
	require.Equal(t, witness60B, engineFresh.GetCommitWitness(h60.Hash()))

	// Fallback: engine with empty CommitWitness cache resolves h60 signers from h61.Extra LastCommit.
	engineFallback, err := New(cfg, rawdb.NewMemoryDatabase())
	require.NoError(t, err)
	engineFallback.chain = chain
	fbVals, err := engineFallback.Validators(h60)
	require.NoError(t, err)
	require.Equal(t, addrs, fbVals)
	fbSigners, err := engineFallback.Signers(h60)
	require.NoError(t, err)
	require.Len(t, fbSigners, 5)
}
