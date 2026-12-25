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
	errPQNonceTooLow       = errors.New("PQ envelope nonce too low")
	// errPQPeerMisbehavior marks cryptographic or structural sidecar violations
	// that an honest peer would never send, triggering peer disconnection on P2P ingress.
	errPQPeerMisbehavior = errors.New("malicious PQ sidecar payload")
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

func (b *EthAPIBackend) getPQRound(ctx context.Context) (uint32, error) {
	roundOut, err := b.callSystemView(ctx, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, "roundNumber")
	if err != nil || len(roundOut) == 0 {
		return 0, fmt.Errorf("failed to query roundNumber: %w", err)
	}
	roundBig, ok := roundOut[0].(*big.Int)
	if !ok {
		return 0, errors.New("unexpected roundNumber type")
	}
	return uint32(roundBig.Uint64()), nil
}

func (b *EthAPIBackend) getNextEpochStartHeight(ctx context.Context) uint64 {
	if nextOut, err := b.callSystemView(ctx, systemcontracts.GovernanceProxyHash, systemcontracts.GovernanceABI, "nextEpochStartHeight"); err == nil && len(nextOut) > 0 {
		if nb, ok := nextOut[0].(*big.Int); ok && nb.IsUint64() {
			return nb.Uint64()
		}
	}
	return 0
}

func (b *EthAPIBackend) getPQCommitteeByRound(ctx context.Context, round uint32) (*pqtpke.CommitteePublicKey, error) {
	if round == 0 {
		return nil, errPQCommitteeNotReady
	}
	b.pqCommitteeMu.RLock()
	if b.pqCommitteeCache != nil {
		if comm, ok := b.pqCommitteeCache[round]; ok {
			b.pqCommitteeMu.RUnlock()
			return comm, nil
		}
	}
	b.pqCommitteeMu.RUnlock()

	out, err := b.callSystemView(ctx, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, "getPQCommitteeBundle", big.NewInt(int64(round)))
	if err != nil || len(out) == 0 {
		return nil, fmt.Errorf("failed to query getPQCommitteeBundle(%d): %w", round, err)
	}
	raw, ok := out[0].([]byte)
	if !ok || len(raw) == 0 {
		return nil, errPQCommitteeNotReady
	}
	comm, err := antimev.PQCommitteeFromBundle(raw)
	if err != nil {
		return nil, err
	}
	b.pqCommitteeMu.Lock()
	if b.pqCommitteeCache == nil {
		b.pqCommitteeCache = make(map[uint32]*pqtpke.CommitteePublicKey)
	}
	b.pqCommitteeCache[round] = comm
	b.pqCommitteeMu.Unlock()
	return comm, nil
}

// PQCommittee implements eth_pqCommittee.
func (b *EthAPIBackend) PQCommittee(ctx context.Context) (*antimev.PQCommitteeInfo, error) {
	head := b.CurrentHeader()
	if head == nil || !b.ChainConfig().IsNeoXPQAMEV(head.Number) {
		return nil, errPQAMEVNotActive
	}
	currentRound, err := b.getPQRound(ctx)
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

	return &antimev.PQCommitteeInfo{
		CurrentRound:         currentRound,
		CommitteeID:          cid,
		Threshold:            currentCommittee.Threshold,
		Total:                currentCommittee.Total,
		PubKeys:              pubKeys,
		NextEpochStartHeight: b.getNextEpochStartHeight(ctx),
	}, nil
}

// precheckPQSidecar enforces all cheap pre-authentication, policy, epoch, and quota
// checks shared by RPC (eth_uploadPQEnvelope) and P2P (verifyInboundPQSidecar) ingress
// BEFORE running MPCitH-VE verification.
// Cryptographic/structural violations wrap errPQPeerMisbehavior; transient state-race
// rejections (fork/epoch boundary, balance, nonce, blacklist, quota) do not.
func (b *EthAPIBackend) precheckPQSidecar(raw []byte, envCtx pqtpke.EnvelopeContext, authSig []byte) (common.Hash, error) {
	if len(raw) == 0 || len(raw) > antimev.MaxPQSidecarSize {
		return common.Hash{}, fmt.Errorf("%w: %w: %d bytes", errPQPeerMisbehavior, antimev.ErrPQSidecarTooLarge, len(raw))
	}
	if envCtx.GasLimit < antimev.MinEncryptedGasLimit {
		return common.Hash{}, fmt.Errorf("%w: invalid encrypted gas limit: got %d, min %d", errPQPeerMisbehavior, envCtx.GasLimit, antimev.MinEncryptedGasLimit)
	}
	sender := common.BytesToAddress(envCtx.Sender[:])
	if sender == (common.Address{}) {
		return common.Hash{}, fmt.Errorf("%w: zero sender address", errPQPeerMisbehavior)
	}

	envHash := antimev.ComputePQSidecarHash(raw)

	// 1. Pre-Auth: verify sender's ECDSA upload signature before any state or ZK work.
	if err := antimev.VerifyPQUploadAuthSig(sender, envCtx.Epoch, envHash, authSig); err != nil {
		return common.Hash{}, fmt.Errorf("%w: %w", errPQPeerMisbehavior, err)
	}

	head := b.CurrentHeader()
	if head == nil || !b.ChainConfig().IsNeoXPQAMEV(head.Number) {
		return common.Hash{}, errPQAMEVNotActive
	}
	if b.eth.beacon == nil {
		return common.Hash{}, errPQCommitteeNotReady
	}

	// 2. State checks: O(1) slot-0 epoch check, Policy blacklist, balance, and nonce.
	stateDb, err := b.eth.blockchain.State()
	if err != nil {
		return common.Hash{}, err
	}
	roundBig := stateDb.GetState(systemcontracts.KeyManagementProxyHash, common.Hash{}).Big()
	if roundBig.Sign() <= 0 {
		return common.Hash{}, errPQCommitteeNotReady
	}
	currentRound := uint32(roundBig.Uint64())
	if envCtx.Epoch != currentRound {
		return common.Hash{}, fmt.Errorf("%w: invalid PQ epoch %d (current %d)", antimev.ErrPQEpochRotation, envCtx.Epoch, currentRound)
	}
	if stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetBlackListStateHash(sender)) != (common.Hash{}) {
		return common.Hash{}, errPQSenderBlacklisted
	}
	if envCtx.TxNonce < stateDb.GetNonce(sender) {
		return common.Hash{}, fmt.Errorf("%w: got %d, state %d", errPQNonceTooLow, envCtx.TxNonce, stateDb.GetNonce(sender))
	}
	baseFee := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetBaseFeeStateHash()).Big()
	minTip := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetMinGasTipCapStateHash()).Big()
	envFee := stateDb.GetState(systemcontracts.PolicyProxyHash, systemcontracts.GetEnvelopeFeeStateHash()).Big()
	minGasPrice := new(big.Int).Add(baseFee, minTip)
	minGasPrice.Add(minGasPrice, envFee)
	minCost := new(big.Int).Mul(minGasPrice, new(big.Int).SetUint64(uint64(envCtx.GasLimit)))
	if stateDb.GetBalance(sender).ToBig().Cmp(minCost) < 0 {
		return common.Hash{}, errPQInsufficientFunds
	}

	// 3. Per-account unmined sidecar quota before ZK proof verification.
	if !b.eth.beacon.CanAcceptPQSidecarAccount(sender) {
		return common.Hash{}, antimev.ErrPQSidecarAccountQuotaExceeded
	}
	return envHash, nil
}

// UploadPQEnvelope implements eth_uploadPQEnvelope with pre-authentication
// (signature, StateDB blacklist/balance/nonce, epoch, and per-account sidecar quota)
// BEFORE executing MPCitH-VE verification.
func (b *EthAPIBackend) UploadPQEnvelope(ctx context.Context, args antimev.UploadPQEnvelopeArgs) (common.Hash, error) {
	if b.eth.beacon == nil {
		return common.Hash{}, errPQCommitteeNotReady
	}
	if len(args.Sidecar) > 0 && len(args.Sidecar) <= antimev.MaxPQSidecarSize {
		envHash := antimev.ComputePQSidecarHash(args.Sidecar)
		if b.eth.beacon.HasPQSidecar(envHash) {
			return envHash, nil
		}
	}

	envCtx := antimev.BuildPQEnvelopeContext(args.Epoch, args.GasLimit, args.InnerTxHash, args.Sender, uint64(args.Nonce))
	if _, err := b.precheckPQSidecar(args.Sidecar, envCtx, args.AuthSig); err != nil {
		return common.Hash{}, err
	}

	// Verify 168-bit MPCitH-VE + Rain-8 proof bound to EnvelopeContext.
	committee, err := b.getPQCommitteeByRound(ctx, args.Epoch)
	if err != nil {
		return common.Hash{}, err
	}
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, args.Sidecar, envCtx)
	if err != nil {
		return common.Hash{}, err
	}
	rawCopy := make([]byte, len(args.Sidecar))
	copy(rawCopy, args.Sidecar)
	sigCopy := make([]byte, len(args.AuthSig))
	copy(sigCopy, args.AuthSig)

	if err := b.eth.beacon.NotifyPQSidecar(&antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    args.Epoch,
		Sender:   args.Sender,
		Context:  envCtx,
		AuthSig:  sigCopy,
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

	// Enforce current-round PQ epoch: only envelopes targeting currentRound are
	// decrypted by dBFT; reject stale (< currentRound) or premature (> currentRound) epochs.
	if eth.APIBackend != nil {
		if currentRound, err := eth.APIBackend.getPQRound(context.Background()); err == nil && currentRound > 0 {
			if envCtx.Epoch != currentRound {
				return antimev.ErrPQEpochRotation
			}
		}
	}

	return eth.hasValidPQSidecarForTx(tx, from)
}

// hasValidPQSidecarForTx performs a fast O(1) in-memory check that a V2 PQ
// Envelope transaction still has its verified, context-matching PQSidecar
// cached in the beacon client. Used during block building alongside the O(1)
// state-backed epoch window check in miner/worker.go.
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
	if entry.Epoch != envCtx.Epoch || entry.Context != envCtx || entry.Envelope == nil || hdr.CiphertextHash() != entry.Envelope.CiphertextHash {
		return antimev.ErrPQSidecarContextMismatch
	}
	return nil
}

// verifyInboundPQSidecar verifies a PQSidecar received over the BEACON4 P2P
// protocol using the same pre-authentication, policy, epoch, and quota rules as
// RPC upload before verifying its MPCitH-VE + Rain-8 proof.
func (eth *Ethereum) verifyInboundPQSidecar(pkt *beaconproto.PendingPQSidecar) (*antimev.PQSidecarEntry, error) {
	if pkt == nil || len(pkt.Raw) == 0 || len(pkt.Raw) > antimev.MaxPQSidecarSize {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, antimev.ErrPQSidecarTooLarge)
	}
	envCtx, err := antimev.PQEnvelopeContextFromBytes(pkt.Context)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, err)
	}
	if envCtx.Epoch != pkt.Epoch {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, antimev.ErrPQSidecarContextMismatch)
	}
	if eth.APIBackend == nil {
		return nil, errPQCommitteeNotReady
	}
	if _, err := eth.APIBackend.precheckPQSidecar(pkt.Raw, envCtx, pkt.AuthSig); err != nil {
		return nil, err
	}
	committee, err := eth.APIBackend.getPQCommitteeByRound(context.Background(), pkt.Epoch)
	if err != nil {
		return nil, err
	}
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, pkt.Raw, envCtx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, err)
	}
	if verifiedHash != pkt.Hash() {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, antimev.ErrInvalidPQEnvelope)
	}
	sender := common.BytesToAddress(envCtx.Sender[:])
	rawCopy := make([]byte, len(pkt.Raw))
	copy(rawCopy, pkt.Raw)
	sigCopy := make([]byte, len(pkt.AuthSig))
	copy(sigCopy, pkt.AuthSig)
	return &antimev.PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    pkt.Epoch,
		Sender:   sender,
		Context:  envCtx,
		AuthSig:  sigCopy,
		Raw:      rawCopy,
		Envelope: env,
		Cache:    cache,
	}, nil
}
