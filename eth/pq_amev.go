package eth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	beaconproto "github.com/ethereum/go-ethereum/eth/protocols/beacon"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/rpc"
)

var (
	errPQAMEVNotActive     = errors.New("post-quantum Anti-MEV fork is not active")
	errPQCommitteeNotReady = errors.New("post-quantum committee keys are not ready")
	errPQSenderBlacklisted = errors.New("sender is blacklisted by policy")
	errPQInsufficientFunds = errors.New("insufficient balance for PQ envelope fee")
)

func (b *EthAPIBackend) callSystemView(ctx context.Context, contract common.Address, contractABI abi.ABI, method string, args ...any) ([]any, error) {
	data, err := contractABI.Pack(method, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to pack %s: %w", method, err)
	}
	msgData := hexutil.Bytes(data)
	gas := hexutil.Uint64(50_000_000)
	callArgs := ethapi.TransactionArgs{
		Gas:  &gas,
		To:   &contract,
		Data: &msgData,
	}
	res, err := ethapi.DoCall(ctx, b, callArgs, rpc.BlockNumberOrHashWithNumber(rpc.LatestBlockNumber), nil, nil, 0, math.MaxUint64)
	if err != nil {
		return nil, err
	}
	if res.Err != nil {
		return nil, res.Err
	}
	return contractABI.Unpack(method, res.ReturnData)
}

func (b *EthAPIBackend) getPQRoundAndNextEpoch(ctx context.Context) (uint32, uint64, error) {
	roundOut, err := b.callSystemView(ctx, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, "roundNumber")
	if err != nil || len(roundOut) == 0 {
		return 0, 0, fmt.Errorf("failed to query roundNumber: %w", err)
	}
	roundBig, ok := roundOut[0].(*big.Int)
	if !ok {
		return 0, 0, errors.New("unexpected roundNumber type")
	}

	var nextEpoch uint64
	if nextOut, err := b.callSystemView(ctx, systemcontracts.GovernanceProxyHash, systemcontracts.GovernanceABI, "nextEpochStartHeight"); err == nil && len(nextOut) > 0 {
		if nb, ok := nextOut[0].(*big.Int); ok && nb.IsUint64() {
			nextEpoch = nb.Uint64()
		}
	}
	return uint32(roundBig.Uint64()), nextEpoch, nil
}

func (b *EthAPIBackend) getPQCommitteeByRound(ctx context.Context, round uint32) (*pqtpke.CommitteePublicKey, error) {
	if round == 0 {
		return nil, errPQCommitteeNotReady
	}
	out, err := b.callSystemView(ctx, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, "getPQCommitteeBundle", big.NewInt(int64(round)))
	if err != nil || len(out) == 0 {
		return nil, fmt.Errorf("failed to query getPQCommitteeBundle(%d): %w", round, err)
	}
	raw, ok := out[0].([]byte)
	if !ok || len(raw) == 0 {
		return nil, errPQCommitteeNotReady
	}
	return antimev.PQCommitteeFromBundle(raw)
}

// PQCommittee implements eth_pqCommittee.
func (b *EthAPIBackend) PQCommittee(ctx context.Context) (*antimev.PQCommitteeInfo, error) {
	head := b.CurrentHeader()
	if head == nil || !b.ChainConfig().IsNeoXPQAMEV(head.Number) {
		return nil, errPQAMEVNotActive
	}
	currentRound, nextEpoch, err := b.getPQRoundAndNextEpoch(ctx)
	if err != nil {
		return nil, err
	}
	currentCommittee, err := b.getPQCommitteeByRound(ctx, currentRound)
	if err != nil {
		return nil, err
	}

	cid := common.Hash(currentCommittee.KEMCommitteeID())
	pubKeys := make([]hexutil.Bytes, len(currentCommittee.Nodes))
	for i, n := range currentCommittee.Nodes {
		cp := make([]byte, len(n.KEMPK))
		copy(cp, n.KEMPK[:])
		pubKeys[i] = cp
	}

	info := &antimev.PQCommitteeInfo{
		CurrentRound:         currentRound,
		CommitteeID:          cid,
		Threshold:            currentCommittee.Threshold,
		Total:                currentCommittee.Total,
		PubKeys:              pubKeys,
		NextEpochStartHeight: nextEpoch,
	}

	if pendingCommittee, err := b.getPQCommitteeByRound(ctx, currentRound+1); err == nil && pendingCommittee != nil {
		info.PendingRound = currentRound + 1
		pcid := common.Hash(pendingCommittee.KEMCommitteeID())
		info.PendingCommitteeID = &pcid
		pendingPubs := make([]hexutil.Bytes, len(pendingCommittee.Nodes))
		for i, n := range pendingCommittee.Nodes {
			cp := make([]byte, len(n.KEMPK))
			copy(cp, n.KEMPK[:])
			pendingPubs[i] = cp
		}
		info.PendingPubKeys = pendingPubs
		if nextEpoch > 0 && head.Number.Uint64()+antimev.PQPreEpochSwitchWindow >= nextEpoch {
			info.UsePending = true
		}
	}
	return info, nil
}

// UploadPQEnvelope implements eth_uploadPQEnvelope with pre-authentication
// (signature, StateDB blacklist/balance, and per-account sidecar quota) BEFORE
// executing MPCitH-VE verification.
func (b *EthAPIBackend) UploadPQEnvelope(ctx context.Context, args antimev.UploadPQEnvelopeArgs) (common.Hash, error) {
	head := b.CurrentHeader()
	if head == nil || !b.ChainConfig().IsNeoXPQAMEV(head.Number) {
		return common.Hash{}, errPQAMEVNotActive
	}
	if len(args.Sidecar) == 0 || len(args.Sidecar) > antimev.MaxPQSidecarSize {
		return common.Hash{}, fmt.Errorf("%w: %d bytes", antimev.ErrPQSidecarTooLarge, len(args.Sidecar))
	}
	if args.GasLimit < antimev.MinEncryptedGasLimit {
		return common.Hash{}, fmt.Errorf("invalid encrypted gas limit: got %d, min %d", args.GasLimit, antimev.MinEncryptedGasLimit)
	}

	if b.eth.beacon == nil {
		return common.Hash{}, errPQCommitteeNotReady
	}
	envHash := antimev.ComputePQSidecarHash(args.Sidecar)
	if b.eth.beacon.HasPQSidecar(envHash) {
		return envHash, nil
	}

	// 1. Pre-Auth: verify sender's ECDSA upload signature before any heavy work.
	if err := antimev.VerifyPQUploadAuthSig(args.Sender, args.Epoch, envHash, args.AuthSig); err != nil {
		return common.Hash{}, err
	}

	// 2. Pre-Auth: check Policy blacklist & account balance covers minimum envelope fee.
	stateDb, err := b.eth.blockchain.State()
	if err != nil {
		return common.Hash{}, err
	}
	if stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetBlackListStateHash(args.Sender)) != (common.Hash{}) {
		return common.Hash{}, errPQSenderBlacklisted
	}
	baseFee := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetBaseFeeStateHash()).Big()
	minTip := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMinGasTipCapStateHash()).Big()
	envFee := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetEnvelopeFeeStateHash()).Big()
	minGasPrice := new(big.Int).Add(baseFee, minTip)
	minGasPrice.Add(minGasPrice, envFee)
	minCost := new(big.Int).Mul(minGasPrice, new(big.Int).SetUint64(uint64(args.GasLimit)))
	if stateDb.GetBalance(args.Sender).ToBig().Cmp(minCost) < 0 {
		return common.Hash{}, errPQInsufficientFunds
	}

	// 3. Pre-Auth: enforce per-account unmined sidecar quota before ZK proof verification.
	if !b.eth.beacon.CanAcceptPQSidecarAccount(args.Sender) {
		return common.Hash{}, antimev.ErrPQSidecarAccountQuotaExceeded
	}

	// 4. Epoch & pre-epoch rotation check.
	currentRound, nextEpoch, err := b.getPQRoundAndNextEpoch(ctx)
	if err != nil {
		return common.Hash{}, err
	}
	if args.Epoch != currentRound && args.Epoch != currentRound+1 {
		return common.Hash{}, fmt.Errorf("invalid PQ epoch %d (current %d)", args.Epoch, currentRound)
	}
	if args.Epoch == currentRound && nextEpoch > 0 && head.Number.Uint64()+antimev.PQPreEpochSwitchWindow >= nextEpoch {
		if _, err := b.getPQCommitteeByRound(ctx, currentRound+1); err == nil {
			return common.Hash{}, antimev.ErrPQEpochRotation
		}
	}

	// 5. Verify 168-bit MPCitH-VE proof bound to EnvelopeContext (with RepHashes early-abort).
	committee, err := b.getPQCommitteeByRound(ctx, args.Epoch)
	if err != nil {
		return common.Hash{}, err
	}
	envCtx := antimev.BuildPQEnvelopeContext(args.Epoch, args.GasLimit, args.InnerTxHash, args.Sender, uint64(args.Nonce))
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, args.Sidecar, envCtx)
	if err != nil {
		return common.Hash{}, err
	}
	rawCopy := make([]byte, len(args.Sidecar))
	copy(rawCopy, args.Sidecar)

	if err := b.eth.beacon.NotifyPQSidecar(&antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    args.Epoch,
		Sender:   args.Sender,
		Context:  envCtx,
		Raw:      rawCopy,
		Envelope: env,
		Cache:    cache,
	}); err != nil {
		return common.Hash{}, err
	}
	if b.eth.handler != nil {
		b.eth.handler.AnnouncePQSidecar(verifiedHash)
	}
	return verifiedHash, nil
}

// validatePQEnvelopeTx is installed on LegacyPool to intercept invalid or
// unbacked V2 PQ Envelope transactions before they enter the mempool.
func (eth *Ethereum) validatePQEnvelopeTx(tx *types.Transaction, from common.Address) error {
	head := eth.blockchain.CurrentHeader()
	if head == nil || !eth.blockchain.Config().IsNeoXPQAMEV(head.Number) {
		return errPQAMEVNotActive
	}
	hdr, err := antimev.DecodeEnvelopeV2(tx)
	if err != nil {
		return err
	}
	envCtx := hdr.Context(from, tx.Nonce())

	// Enforce pre-epoch switch window: reject newly incoming envelopes targeting
	// the outgoing epoch once pending committee keys are packed and within k=10 blocks.
	if eth.APIBackend != nil {
		if currentRound, nextEpoch, err := eth.APIBackend.getPQRoundAndNextEpoch(context.Background()); err == nil {
			if envCtx.Epoch < currentRound {
				return antimev.ErrPQEpochRotation
			}
			if envCtx.Epoch == currentRound && nextEpoch > 0 && head.Number.Uint64()+antimev.PQPreEpochSwitchWindow >= nextEpoch {
				if _, err := eth.APIBackend.getPQCommitteeByRound(context.Background(), currentRound+1); err == nil {
					return antimev.ErrPQEpochRotation
				}
			}
		}
	}

	return eth.hasValidPQSidecarForTx(tx, from)
}

// hasValidPQSidecarForTx performs a fast O(1) in-memory check that a V2 PQ
// Envelope transaction still has its verified, context-matching PQSidecar
// cached in the beacon client. Used during block building (unlike
// validatePQEnvelopeTx, it does not re-apply the pre-epoch admission switch
// window so already-admitted envelopes for the outgoing epoch remain
// includable until the epoch actually rotates).
func (eth *Ethereum) hasValidPQSidecarForTx(tx *types.Transaction, from common.Address) error {
	hdr, err := antimev.DecodeEnvelopeV2(tx)
	if err != nil {
		return err
	}
	if eth.beacon == nil {
		return antimev.ErrPQSidecarNotFound
	}
	entry, ok := eth.beacon.GetPQSidecar(hdr.SidecarHash)
	if !ok {
		return antimev.ErrPQSidecarNotFound
	}
	envCtx := hdr.Context(from, tx.Nonce())
	if entry.Epoch != envCtx.Epoch || entry.Context != envCtx {
		return antimev.ErrPQSidecarContextMismatch
	}
	return nil
}

// verifyInboundPQSidecar verifies a PQSidecar received over the BEACON4 P2P
// protocol against on-chain KeyManagementV2 committee keys before caching it
// in the beacon client.
func (eth *Ethereum) verifyInboundPQSidecar(pkt *beaconproto.PendingPQSidecar) (*antimev.PQSidecarEntry, error) {
	if pkt == nil || len(pkt.Raw) == 0 || len(pkt.Raw) > antimev.MaxPQSidecarSize {
		return nil, antimev.ErrPQSidecarTooLarge
	}
	envCtx, err := antimev.PQEnvelopeContextFromBytes(pkt.Context)
	if err != nil {
		return nil, err
	}
	if envCtx.Epoch != pkt.Epoch {
		return nil, antimev.ErrPQSidecarContextMismatch
	}
	sender := common.BytesToAddress(envCtx.Sender[:])
	if eth.beacon == nil || !eth.beacon.CanAcceptPQSidecarAccount(sender) {
		return nil, antimev.ErrPQSidecarAccountQuotaExceeded
	}
	if eth.APIBackend == nil {
		return nil, errPQCommitteeNotReady
	}
	committee, err := eth.APIBackend.getPQCommitteeByRound(context.Background(), pkt.Epoch)
	if err != nil {
		return nil, err
	}
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, pkt.Raw, envCtx)
	if err != nil {
		return nil, err
	}
	if verifiedHash != pkt.Hash() {
		return nil, antimev.ErrInvalidPQEnvelope
	}
	rawCopy := make([]byte, len(pkt.Raw))
	copy(rawCopy, pkt.Raw)
	return &antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    pkt.Epoch,
		Sender:   sender,
		Context:  envCtx,
		Raw:      rawCopy,
		Envelope: env,
		Cache:    cache,
	}, nil
}
