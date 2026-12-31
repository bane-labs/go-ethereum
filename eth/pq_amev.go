package eth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"runtime"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	beaconproto "github.com/ethereum/go-ethereum/eth/protocols/beacon"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/rpc"
)

const (
	pqVerifyFailCooldown  = 10 * time.Second
	pqFailMapMaxEntries   = 4096
	pqBadSidecarCacheSize = 4096
)

var (
	errPQAMEVNotActive     = errors.New("post-quantum Anti-MEV fork is not active")
	errPQCommitteeNotReady = errors.New("post-quantum committee keys are not ready")
	errPQSenderBlacklisted = errors.New("sender is blacklisted by policy")
	errPQInsufficientFunds = errors.New("insufficient balance for PQ envelope fee")
	errPQNonceTooLow       = errors.New("PQ envelope nonce too low")
	errPQUploadCooldown    = errors.New("sender temporarily rate-limited after failed PQ proof")
	errPQUploadBusy        = errors.New("PQ proof verification queue busy, retry later")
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

func (b *EthAPIBackend) acquirePQVerifySem(ctx context.Context) (func(), error) {
	b.pqVerifySemOnce.Do(func() {
		capN := runtime.NumCPU() / 2
		if capN < 2 {
			capN = 2
		}
		if capN > 8 {
			capN = 8
		}
		b.pqVerifySem = make(chan struct{}, capN)
	})
	select {
	case b.pqVerifySem <- struct{}{}:
		return func() { <-b.pqVerifySem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
		return nil, errPQUploadBusy
	}
}

func (b *EthAPIBackend) isPQSenderInCooldown(sender common.Address) bool {
	b.pqFailMu.Lock()
	defer b.pqFailMu.Unlock()
	if b.pqFailUntil == nil {
		return false
	}
	until, ok := b.pqFailUntil[sender]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(b.pqFailUntil, sender)
		return false
	}
	return true
}

func (b *EthAPIBackend) recordPQVerifyFailure(sender common.Address) {
	now := time.Now()
	b.pqFailMu.Lock()
	defer b.pqFailMu.Unlock()
	if b.pqFailUntil == nil {
		b.pqFailUntil = make(map[common.Address]time.Time)
	}
	if len(b.pqFailUntil) >= pqFailMapMaxEntries {
		for addr, until := range b.pqFailUntil {
			if now.After(until) {
				delete(b.pqFailUntil, addr)
			}
		}
		if len(b.pqFailUntil) >= pqFailMapMaxEntries {
			clear(b.pqFailUntil)
		}
	}
	b.pqFailUntil[sender] = now.Add(pqVerifyFailCooldown)
}

// PQCommittee implements eth_pqCommittee.
func (b *EthAPIBackend) PQCommittee(ctx context.Context) (*antimev.PQCommitteeInfo, error) {
	head := b.CurrentHeader()
	if head == nil || !b.ChainConfig().IsNeoXPQAMEV(head.Number) {
		return nil, errPQAMEVNotActive
	}
	stateDb, err := b.eth.blockchain.State()
	if err != nil {
		return nil, err
	}
	roundBig := stateDb.GetState(systemcontracts.KeyManagementProxyHash, common.Hash{}).Big()
	if roundBig.Sign() <= 0 {
		return nil, errPQCommitteeNotReady
	}
	currentRound := uint32(roundBig.Uint64())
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
	if err := antimev.VerifyPQUploadAuthSig(sender, b.ChainConfig().ChainID, envCtx.Epoch, envHash, authSig); err != nil {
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
// (signature, StateDB blacklist/balance/nonce, epoch, atomic per-account quota
// reservation, failed-proof cooldown, and global concurrency cap) BEFORE
// executing MPCitH-VE verification.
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

	if b.isPQSenderInCooldown(args.Sender) {
		return common.Hash{}, errPQUploadCooldown
	}

	envCtx := antimev.BuildPQEnvelopeContext(args.Epoch, args.GasLimit, args.InnerTxHash, args.Sender, uint64(args.Nonce))
	if _, err := b.precheckPQSidecar(args.Sidecar, envCtx, args.AuthSig); err != nil {
		return common.Hash{}, err
	}

	// Atomically reserve a per-account in-flight slot to close concurrent quota TOCTOU.
	releaseAcct, ok := b.eth.beacon.ReservePQSidecarAccount(args.Sender)
	if !ok {
		return common.Hash{}, antimev.ErrPQSidecarAccountQuotaExceeded
	}
	defer releaseAcct()

	// Cap global concurrent MPCitH-VE proof verifications across RPC uploads.
	releaseSem, err := b.acquirePQVerifySem(ctx)
	if err != nil {
		return common.Hash{}, err
	}
	defer releaseSem()

	// Verify 168-bit MPCitH-VE + Rain-8 proof bound to EnvelopeContext.
	committee, err := b.getPQCommitteeByRound(ctx, args.Epoch)
	if err != nil {
		return common.Hash{}, err
	}
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, args.Sidecar, envCtx)
	if err != nil {
		b.recordPQVerifyFailure(args.Sender)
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
		if replay := b.eth.handler.popDeferredPQTxs([]common.Hash{verifiedHash}); len(replay) > 0 && b.eth.handler.txpool != nil {
			go b.eth.handler.txpool.Add(replay, false)
		}
	}
	return verifiedHash, nil
}

// validatePQEnvelopeTx is installed on LegacyPool to intercept unbacked V2 PQ
// Envelope transactions before they enter the mempool. Epoch enforcement is
// performed O(1) against opts.State in txpool.ValidateTransactionWithState
// so no StateAt or EVM DoCall executes under LegacyPool.mu.
func (eth *Ethereum) validatePQEnvelopeTx(tx *types.Transaction, from common.Address) error {
	head := eth.blockchain.CurrentHeader()
	if head == nil || !eth.blockchain.Config().IsNeoXPQAMEV(head.Number) {
		return errPQAMEVNotActive
	}
	return eth.hasValidPQSidecarForTx(tx, from)
}

// hasPQSidecar performs a read-only O(1) presence check (without refreshing LRU)
// for LegacyPool eviction of expired/evicted V2 PQ envelopes.
func (eth *Ethereum) hasPQSidecar(hash common.Hash) bool {
	return eth.beacon != nil && eth.beacon.HasPQSidecar(hash)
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

func pqSidecarBadKey(epoch uint32, envHash common.Hash, envCtx pqtpke.EnvelopeContext) common.Hash {
	ctxBytes := envCtx.Bytes()
	var buf [4 + common.HashLength + len(ctxBytes)]byte
	binary.BigEndian.PutUint32(buf[:4], epoch)
	copy(buf[4:4+common.HashLength], envHash[:])
	copy(buf[4+common.HashLength:], ctxBytes[:])
	return crypto.Keccak256Hash(buf[:])
}

func (b *EthAPIBackend) badPQSidecarCache() *lru.Cache[common.Hash, struct{}] {
	b.pqBadCacheOnce.Do(func() {
		b.pqBadCache = lru.NewCache[common.Hash, struct{}](pqBadSidecarCacheSize)
	})
	return b.pqBadCache
}

func (b *EthAPIBackend) isBadPQSidecar(key common.Hash) bool {
	return b.badPQSidecarCache().Contains(key)
}

func (b *EthAPIBackend) markBadPQSidecar(key common.Hash) {
	b.badPQSidecarCache().Add(key, struct{}{})
}

// verifyInboundPQSidecar verifies a PQSidecar received over the BEACON4 P2P
// protocol using the same pre-authentication, policy, epoch, atomic account
// quota, and global verification concurrency limits as RPC upload before
// verifying its MPCitH-VE + Rain-8 proof. Invalid cryptographic payloads are
// cached by (epoch, envHash, context) rather than sender so a malicious peer
// mutating pkt.Context cannot grief an honest sender into cooldown.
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
	pktHash := pkt.Hash()
	badKey := pqSidecarBadKey(pkt.Epoch, pktHash, envCtx)
	if eth.APIBackend.isBadPQSidecar(badKey) {
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, antimev.ErrInvalidPQEnvelope)
	}
	if _, err := eth.APIBackend.precheckPQSidecar(pkt.Raw, envCtx, pkt.AuthSig); err != nil {
		return nil, err
	}
	sender := common.BytesToAddress(envCtx.Sender[:])
	// Atomically reserve an in-flight per-account slot to close concurrent quota TOCTOU.
	releaseAcct, ok := eth.beacon.ReservePQSidecarAccount(sender)
	if !ok {
		return nil, antimev.ErrPQSidecarAccountQuotaExceeded
	}
	defer releaseAcct()

	// Share the global MPCitH-VE concurrency cap with RPC uploads so P2P peers
	// cannot saturate CPU; saturation returns soft errPQUploadBusy without
	// disconnecting honest relaying peers.
	releaseSem, err := eth.APIBackend.acquirePQVerifySem(context.Background())
	if err != nil {
		return nil, err
	}
	defer releaseSem()

	committee, err := eth.APIBackend.getPQCommitteeByRound(context.Background(), pkt.Epoch)
	if err != nil {
		return nil, err
	}
	env, cache, verifiedHash, err := antimev.PQVerifySidecar(committee, pkt.Raw, envCtx)
	if err != nil {
		eth.APIBackend.markBadPQSidecar(badKey)
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, err)
	}
	if verifiedHash != pktHash {
		eth.APIBackend.markBadPQSidecar(badKey)
		return nil, fmt.Errorf("%w: %w", errPQPeerMisbehavior, antimev.ErrInvalidPQEnvelope)
	}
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
