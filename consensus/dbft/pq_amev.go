package dbft

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/log"
	"github.com/nspcc-dev/dbft"
)

const (
	pqKemRegRetryBlocks        = 20
	maxPQCommitteeCacheEntries = 16
)

// envelopeDataV2 holds decoded post-quantum V2 Envelope metadata (0xfffffffe)
// together with its verified PQSidecarEntry and bound EnvelopeContext.
type envelopeDataV2 struct {
	index   int
	header  antimev.EnvelopeV2Header
	context pqtpke.EnvelopeContext
	entry   *antimev.PQSidecarEntry
}

// decodeEnvelopeDataV2 decodes a V2 PQ Envelope transaction header and inline
// ciphertext, resolving and binding its verified PQSidecarEntry via getPQSidecar.
func decodeEnvelopeDataV2(tx *types.Transaction, signer types.Signer, getPQSidecar func(common.Hash) (*antimev.PQSidecarEntry, bool)) (envelopeDataV2, error) {
	hdr, err := antimev.DecodeEnvelopeV2(tx)
	if err != nil {
		return envelopeDataV2{}, err
	}
	if getPQSidecar == nil {
		return envelopeDataV2{}, antimev.ErrPQSidecarNotFound
	}
	if hdr.Epoch == 0 {
		return envelopeDataV2{}, fmt.Errorf("%w: invalid epoch 0", antimev.ErrInvalidPQEnvelope)
	}
	sender, err := types.Sender(signer, tx)
	if err != nil {
		return envelopeDataV2{}, fmt.Errorf("failed to recover V2 envelope sender: %w", err)
	}
	envCtx := hdr.Context(sender, tx.Nonce())
	entry, ok := getPQSidecar(hdr.SidecarHash)
	if !ok || entry == nil || entry.Envelope == nil {
		return envelopeDataV2{}, antimev.ErrPQSidecarNotFound
	}
	if entry.Epoch != hdr.Epoch || entry.Context != envCtx || hdr.CiphertextHash() != entry.Envelope.CiphertextHash {
		return envelopeDataV2{}, antimev.ErrPQSidecarContextMismatch
	}
	return envelopeDataV2{
		header:  hdr,
		context: envCtx,
		entry:   entry,
	}, nil
}

// WithRequestPQSidecars sets the callback used to request missing PQ envelope
// sidecars from BEACON4+ neighbor peers.
func (c *DBFT) WithRequestPQSidecars(reqFn func(hashes []common.Hash)) {
	c.requestPQSidecars = reqFn
}

// AuthorizePQ injects the standalone post-quantum ML-KEM-768 keystore into dBFT.
func (c *DBFT) AuthorizePQ(pqKeystore *antimev.PQKeyStore) {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.pqKeystore = pqKeystore
}

// getPQCommittee loads and caches the ML-KEM-768 CommitteePublicKey for round
// from KeyManagement.aggregatedCommitments[round].
func (c *DBFT) getPQCommittee(round uint32, st *state.StateDB, header *types.Header) *pqtpke.CommitteePublicKey {
	if round == 0 || c.backend == nil {
		return nil
	}
	c.pqCommitteeMu.RLock()
	if c.pqCommitteeCache != nil {
		if comm, ok := c.pqCommitteeCache[round]; ok {
			c.pqCommitteeMu.RUnlock()
			return comm
		}
	}
	c.pqCommitteeMu.RUnlock()

	if header == nil && c.chain != nil {
		header = c.chain.CurrentHeader()
	}
	if header == nil {
		return nil
	}
	if st == nil && c.chain != nil {
		s, err := c.chain.StateAt(header.Root, header.Number, header.Time)
		if err != nil {
			return nil
		}
		st = s
	}
	if st == nil {
		return nil
	}

	raw, err := getPQCommitteeBundle(c.backend, uint64(round), st, header)
	if err != nil || len(raw) == 0 {
		return nil
	}
	comm, err := antimev.PQCommitteeFromBundle(raw)
	if err != nil {
		return nil
	}

	c.pqCommitteeMu.Lock()
	if c.pqCommitteeCache == nil {
		c.pqCommitteeCache = make(map[uint32]*pqtpke.CommitteePublicKey)
	}
	c.pqCommitteeCache[round] = comm
	for len(c.pqCommitteeCache) > maxPQCommitteeCacheEntries {
		var oldest uint32
		first := true
		for r := range c.pqCommitteeCache {
			if first || r < oldest {
				oldest = r
				first = false
			}
		}
		delete(c.pqCommitteeCache, oldest)
	}
	c.pqCommitteeMu.Unlock()
	return comm
}

// getPQKemPubkey queries KeyManagementV2.pqKemPubkeys(addr).
func getPQKemPubkey(backend ethapi.Backend, addr common.Address, st *state.StateDB, header *types.Header) ([]byte, error) {
	var result []byte
	err := readFromContract(&result, backend, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, st, header, "pqKemPubkeys", addr)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// getPQCommitteeBundle queries KeyManagementV2.getPQCommitteeBundle(round),
// which reassembles the n * 1184-byte ML-KEM-768 committee bundle from the
// 224-byte hash list stored in aggregatedCommitments[round].
func getPQCommitteeBundle(backend ethapi.Backend, round uint64, st *state.StateDB, header *types.Header) ([]byte, error) {
	var result []byte
	err := readFromContract(&result, backend, systemcontracts.KeyManagementProxyHash, systemcontracts.KeyManagementABIBasic, st, header, "getPQCommitteeBundle", big.NewInt(int64(round)))
	if err != nil {
		return nil, err
	}
	return result, nil
}

// sendPQKemRegistration submits KeyManagementV2.registerPQKemKey(candidate, pubkey).
func sendPQKemRegistration(api *ethapi.TransactionAPI, signer common.Address, candidate common.Address, pubkey []byte) (*common.Hash, error) {
	if api == nil {
		return nil, errNotInitializedBackend
	}
	data, err := systemcontracts.KeyManagementABIBasic.Pack("registerPQKemKey", candidate, pubkey)
	if err != nil {
		return nil, fmt.Errorf("failed to pack registerPQKemKey: %w", err)
	}
	msgData := hexutil.Bytes(data)
	txHash, err := api.SendTransaction(context.Background(), ethapi.TransactionArgs{
		From: &signer,
		To:   &systemcontracts.KeyManagementProxyHash,
		Data: &msgData,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to send registerPQKemKey tx: %w", err)
	}
	return &txHash, nil
}

// maybeRegisterPQKemKey checks whether this validator's ML-KEM-768 public key
// is registered on KeyManagementV2 and submits registerPQKemKey if missing.
func (c *DBFT) maybeRegisterPQKemKey(pqKS *antimev.PQKeyStore, h *types.Header, st *state.StateDB) {
	if pqKS == nil || !pqKS.IsLoaded() || c.backend == nil || c.txAPI == nil {
		return
	}
	c.lock.RLock()
	signer := c.signer
	c.lock.RUnlock()
	if signer == (common.Address{}) {
		return
	}
	height := h.Number.Uint64()
	lastAttempt := c.pqKemRegLastBlock.Load()
	if lastAttempt > 0 && height < (lastAttempt-1)+pqKemRegRetryBlocks {
		return
	}
	localPK, err := pqKS.PQKemPubKey()
	if err != nil || len(localPK) != pqtpke.KEMPublicKeySize {
		return
	}
	onChainPK, err := getPQKemPubkey(c.backend, signer, st, h)
	if err != nil {
		// KeyManagementV2 may not be upgraded yet before fork.
		return
	}
	if bytes.Equal(onChainPK, localPK) {
		return
	}
	c.pqKemRegLastBlock.Store(height + 1)
	pkCopy := bytes.Clone(localPK)
	txAPI := c.txAPI
	go func() {
		if c.closed.Load() {
			return
		}
		txHash, err := sendPQKemRegistration(txAPI, signer, signer, pkCopy)
		if err != nil {
			log.Warn("Failed to submit PQ KEM key registration", "height", height, "err", err)
			return
		}
		log.Info("Submitted PQ ML-KEM-768 public key registration", "height", height, "signer", signer.Hex(), "txHash", txHash.Hex(), "pkPrefix", hex.EncodeToString(pkCopy[:8]))
	}()
}

// handlePQKeySync replaces interactive BLS DKG once NeoXPQAMEV is active.
// It synchronizes the on-chain round number and PQ committee cache without any
// share/reshare/recover transactions, and ensures the local validator's
// ML-KEM-768 public key is registered on-chain using the standalone PQKeyStore.
func (c *DBFT) handlePQKeySync(snap *snapshot, h *types.Header, st *state.StateDB, suspended bool) error {
	round, err := getRoundNumber(c.backend, st, h)
	if err != nil {
		return fmt.Errorf("failed to fetch PQ round number: %w", err)
	}
	epochStartHeight, err := getCurrentEpochStartHeight(c.backend, st, h)
	if err != nil {
		return fmt.Errorf("failed to fetch current epoch start height: %w", err)
	}
	currentCNs, err := getCurrentConsensus(c.backend, st, h)
	if err != nil {
		return fmt.Errorf("failed to fetch current consensus: %w", err)
	}

	snap.EpochStartHeight = epochStartHeight
	snap.Round = round + 1
	snap.CurrentCNs = currentCNs
	snap.initDone = true

	// Warm committee cache for current round.
	if round > 0 {
		_ = c.getPQCommittee(uint32(round), st, h)
	}

	if !suspended {
		c.lock.RLock()
		pqKS := c.pqKeystore
		c.lock.RUnlock()
		c.maybeRegisterPQKemKey(pqKS, h, st)
	}
	return nil
}

// collectPQSidecarHashes extracts the SHA3-256 sidecar hashes of all V2 PQ
// Envelope transactions from a pre-decryption transaction slice.
func collectPQSidecarHashes(txs []*types.Transaction) []common.Hash {
	var hashes []common.Hash
	for _, tx := range txs {
		if hdr, err := antimev.DecodeEnvelopeV2(tx); err == nil {
			hashes = append(hashes, hdr.SidecarHash)
		}
	}
	return hashes
}

// cleanupConfirmedPQSidecars removes confirmed V2 PQ sidecars from the beacon
// client's PQSidecarPool to immediately release per-account sidecar quota.
func (c *DBFT) cleanupConfirmedPQSidecars(hashes []common.Hash) {
	if c.pendingCache == nil || len(hashes) == 0 {
		return
	}
	c.pendingCache.RemovePQSidecars(hashes)
}

// pinActivePQSidecars pins sidecars referenced by the active proposal against TTL/LRU eviction.
func (c *DBFT) pinActivePQSidecars(txs []*types.Transaction) {
	if c.pendingCache == nil {
		return
	}
	c.pendingCache.PinPQSidecars(collectPQSidecarHashes(txs))
}

// pqDecryptPreBlock aggregates 896-byte V2 PQ decryption shares collected in
// PreCommitPayloads and decrypts all current-round V2 PQ envelopes in
// pre.envelopesV2 using pre-verified VerifiedEnvelopeCache (0ms re-verification)
// and per-repetition Commit filtering.
func (c *DBFT) pqDecryptPreBlock(pre *PreBlock, ctx *dbft.Context[common.Hash, *types.Transaction]) ([][]byte, error) {
	if len(pre.envelopesV2) == 0 {
		return nil, nil
	}

	blockNum := pre.header.Number.Uint64() - 1
	sharesByEnv := make([][]pqtpke.VerifiableDecryptionShare, len(pre.envelopesV2))

	for _, preC := range ctx.PreCommitPayloads {
		if preC == nil || preC.ViewNumber() != ctx.ViewNumber {
			continue
		}
		valIdx := int(preC.ValidatorIndex())
		dkgIndex, err := c.backend.GetDKGIndex(blockNum, valIdx)
		if err != nil {
			return nil, fmt.Errorf("get DKG index failed: ValidatorIndex %d, block height %d: %w", valIdx, blockNum, err)
		}
		currRaw := preC.GetPreCommit().(*preCommit).SharesV2()
		if len(currRaw) != len(pre.envelopesV2) {
			continue
		}
		for envIdx := range pre.envelopesV2 {
			sh, err := pqtpke.UnmarshalSharePayload(dkgIndex, currRaw[envIdx][:])
			if err != nil {
				continue
			}
			sharesByEnv[envIdx] = append(sharesByEnv[envIdx], *sh)
		}
	}

	decrypted := make([][]byte, len(pre.envelopesV2))
	for envIdx, d := range pre.envelopesV2 {
		if pre.pqCommitteeCurr == nil || d.entry == nil || d.entry.Envelope == nil {
			decrypted[envIdx] = nil
			continue
		}
		if len(sharesByEnv[envIdx]) < pre.pqCommitteeCurr.Threshold {
			return nil, fmt.Errorf("PQ round %d envelope %d: only %d shares, need %d", pre.dkgRound, envIdx, len(sharesByEnv[envIdx]), pre.pqCommitteeCurr.Threshold)
		}
		plain, rejected, err := antimev.PQAggregateAndDecrypt(pre.pqCommitteeCurr, d.entry.Envelope, d.entry.Cache, d.context, d.header.Nonce, d.header.Ciphertext, sharesByEnv[envIdx])
		if err != nil {
			if !errors.Is(err, pqtpke.ErrCiphertextAuthFailed) && len(sharesByEnv[envIdx]) < pre.pqCommitteeCurr.Total {
				return nil, fmt.Errorf("PQ round %d envelope %d decryption pending more shares: %w", pre.dkgRound, envIdx, err)
			}
			log.Warn("PQ envelope failed decryption, falling back to GovReward",
				"round", pre.dkgRound, "envelope", d.header.SidecarHash, "rejected", rejected, "err", err)
			decrypted[envIdx] = nil
			continue
		}
		if len(rejected) > 0 {
			log.Warn("PQ decryption filtered invalid committee shares", "round", pre.dkgRound, "envelope", d.header.SidecarHash, "rejectedNodeIDs", rejected)
		}
		decrypted[envIdx] = plain
	}

	return decrypted, nil
}
