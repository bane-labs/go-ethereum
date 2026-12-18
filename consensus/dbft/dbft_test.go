package dbft

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/stretchr/testify/require"
)

type mockChainHeaderReader struct {
	ChainHeaderReader
	cfg    *params.ChainConfig
	blocks map[uint64]*types.Block
}

func (m *mockChainHeaderReader) Config() *params.ChainConfig {
	return m.cfg
}

func (m *mockChainHeaderReader) GetBlockByNumber(num uint64) *types.Block {
	return m.blocks[num]
}

func TestVerifyHeaderFutureTimestamp(t *testing.T) {
	now := uint64(time.Now().Unix())
	c := &DBFT{}
	chain := &mockChainHeaderReader{cfg: params.AllEthashProtocolChanges}

	cases := []struct {
		name     string
		isSealed bool
		time     uint64
		wantErr  error
	}{
		{
			name:     "unsealed within proposal future bound passes future check",
			isSealed: false,
			time:     now + allowedFutureProposalTimeSeconds - 1,
			wantErr:  errMissingVanity,
		},
		{
			name:     "unsealed beyond proposal future bound rejected",
			isSealed: false,
			time:     now + allowedFutureProposalTimeSeconds + 2,
			wantErr:  consensus.ErrFutureBlock,
		},
		{
			name:     "sealed beyond proposal bound but within sealed bound passes future check",
			isSealed: true,
			time:     now + allowedFutureProposalTimeSeconds + 2,
			wantErr:  errMissingVanity,
		},
		{
			name:     "sealed beyond sealed future bound rejected",
			isSealed: true,
			time:     now + allowedFutureBlockTimeSeconds + 2,
			wantErr:  consensus.ErrFutureBlock,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := &types.Header{
				Number: big.NewInt(1),
				Time:   tc.time,
			}
			err := c.verifyHeader(chain, header, nil, tc.isSealed)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestVerifyPrepareRequestRejectsFutureTimestamp(t *testing.T) {
	now := uint64(time.Now().Unix())
	parent := types.NewBlockWithHeader(&types.Header{
		Number: big.NewInt(0),
		Time:   now - 5,
	})
	chain := &mockChainHeaderReader{
		cfg:    params.AllEthashProtocolChanges,
		blocks: map[uint64]*types.Block{0: parent},
	}
	c := &DBFT{chain: chain}

	makePayload := func(ts uint64) *Payload {
		p := &Payload{}
		p.msgPayload = &prepareRequest{
			SealingProposal: &types.Header{
				ParentHash: parent.Hash(),
				Number:     big.NewInt(1),
				Time:       ts,
			},
		}
		return p
	}

	// Proposal beyond allowedFutureProposalTimeSeconds must be rejected with ErrFutureBlock
	// so dBFT triggers a view change.
	err := c.verifyPrepareRequestCb(makePayload(now + allowedFutureProposalTimeSeconds + 2))
	require.True(t, errors.Is(err, consensus.ErrFutureBlock), "expected ErrFutureBlock, got %v", err)

	// Proposal within allowedFutureProposalTimeSeconds must pass the future-timestamp check
	// (and fail later on missing extra-data in this minimal header).
	err = c.verifyPrepareRequestCb(makePayload(now + allowedFutureProposalTimeSeconds - 1))
	require.ErrorIs(t, err, errMissingVanity)
}
