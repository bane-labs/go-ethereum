// Copyright 2017 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

// Package dbft implements the proof-of-authority consensus engine.
package dbft

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"math/big"
	"os"
	"sync"
	"sync/atomic"
	"time"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/lru"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/consensus/misc"
	"github.com/ethereum/go-ethereum/consensus/misc/eip1559"
	"github.com/ethereum/go-ethereum/consensus/misc/eip4844"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/legacypool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/crypto/tpke"
	dbftproto "github.com/ethereum/go-ethereum/eth/protocols/dbft"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/internal/ethapi"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
	"github.com/nspcc-dev/dbft"
	"github.com/nspcc-dev/dbft/timer"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/crypto/sha3"
	"golang.org/x/exp/slices"
)

// DBFT proof-of-authority protocol constants.
var (
	uncleHash = types.CalcUncleHash(nil) // Always Keccak256(RLP([])) as uncles are meaningless outside of PoW.

	diffInTurn = big.NewInt(2) // Block difficulty for in-turn signatures
	diffNoTurn = big.NewInt(1) // Block difficulty for out-of-turn signatures

	bigOne = big.NewInt(1)

	emptyWithdrawals = make([]*types.Withdrawal, 0)
)

const (
	// blobSubCap is the capacity of channels receiving blob notifications.
	blobSubCap = 100
	// msgsChCap is a capacity of channel that accepts consensus messages from
	// dBFT protocol.
	msgsChCap = 100
	// crossEpochDecryptionStartRound is the number of DKG round (as denoted in KeyManagement
	// system contract) starting from which continuous cross-epoch Envelopes decryption is supported.
	// First DKG round setups sharing key, second DKG round setups resharing key, hence resharing
	// key may be used for decryption starting from the second round.
	crossEpochDecryptionStartRound = 2
	// allowedFutureProposalTimeSeconds is the maximum seconds from current time
	// allowed for an unsealed consensus proposal before backups reject it and
	// trigger a view change.
	allowedFutureProposalTimeSeconds = uint64(2)
	// commitWitnessCacheSize bounds the in-memory LRU cache of recent ExtraV3
	// off-header Commit witnesses.
	commitWitnessCacheSize = 64
	// maxFutureConsensusBlocks caps how far ahead of current head a dBFT payload
	// may be accepted into the future-message cache.
	maxFutureConsensusBlocks = uint64(16)
)

// Various error messages to mark blocks invalid. These should be private to
// prevent engine specific errors from being referenced in the remainder of the
// codebase, inherently breaking if the engine is swapped out. Please put common
// error types into the consensus package.
var (
	// errUnknownBlock is returned when the list of signers is requested for a block
	// that is not part of the local blockchain.
	errUnknownBlock = errors.New("unknown block")

	// errMissingVanity is returned if a block's extra-data section is shorter than
	// 1 byte, which is required to store the extra version.
	errMissingVanity = errors.New("extra-data 1-byte version prefix missing")

	// errInvalidMixDigest is returned if a block's mix digest is non-zero.
	errInvalidMixDigest = errors.New("zero mix digest (NextConsensus)")

	// errInvalidUncleHash is returned if a block contains an non-empty uncle list.
	errInvalidUncleHash = errors.New("non empty uncle hash")

	// errInvalidDifficulty is returned if the difficulty of a block neither 1 or 2.
	errInvalidDifficulty = errors.New("invalid difficulty")

	// errWrongDifficulty is returned if the difficulty of a block doesn't match the
	// turn of the signer.
	errWrongDifficulty = errors.New("wrong difficulty")

	// errInvalidTimestamp is returned if a block's timestamp is earlier than its
	// parent's timestamp, or not strictly greater than its parent's timestamp
	// starting from the Amsterdam fork.
	errInvalidTimestamp = errors.New("invalid timestamp")

	// errUnauthorizedSigner is returned if a header is signed by a non-authorized entity.
	errUnauthorizedSigner = errors.New("unauthorized signer")

	// errNotInitializedBackend is returned if the eth API backend is not initialized
	errNotInitializedBackend = errors.New("eth API backend is not initialized, DKG can't function properly")
)

// Various error messages to mark Envelopes invalid. These are not relevant to
// block validity, but rather to Envelope processing.
var (
	// errEnvelopeDecryption is returned if an Envelope's data decryption fails.
	errEnvelopeDecryption = errors.New("envelope data decryption failed")

	// errDecryptedDecoding is returned if an Envelope's decrypted data decoding fails.
	errDecryptedDecoding = errors.New("decrypted transaction decoding failed")

	// errDecryptedTypeUnsupported is returned if a decrypted transaction type is unsupported.
	errDecryptedTypeUnsupported = errors.New("decrypted transaction type unsupported")

	// errDecryptedNonceMismatch is returned if a decrypted transaction nonce is different
	// from the nonce of Envelope.
	errDecryptedNonceMismatch = errors.New("decrypted transaction nonce mismatch")

	// errDecryptedUnderpriced is returned if a decrypted transaction gas price is lower
	// than the Envelope.
	errDecryptedUnderpriced = errors.New("decrypted transaction underpriced")

	// errDecryptedSenderMismatch is returned if a decrypted transaction sender is different
	// from the Envelope sender.
	errDecryptedSenderMismatch = errors.New("decrypted transaction sender mismatch")

	// errDecryptedHashMismatch is returned if a decrypted transaction hash is different
	// from the declared hash in Envelope.
	errDecryptedHashMismatch = errors.New("decrypted transaction hash mismatch")

	// errDecryptedGasMismatch is returned if a decrypted transaction gas limit is different
	// from the declared gas limit in Envelope.
	errDecryptedGasMismatch = errors.New("decrypted transaction gas limit mismatch")

	// errDecryptedGasNotAllocated is returned if a decrypted transaction gas limit is
	// higher than the gas allocated in Envelope.
	errDecryptedGasNotAllocated = errors.New("decrypted transaction gas limit not allocated")

	// errDecryptedRejectedByPool is returned if a decrypted transaction is rejected by mempool.
	errDecryptedRejectedByPool = errors.New("decrypted transaction rejected by mempool")

	// errDecryptedRejectedByEVM is returned if a decrypted transaction is rejected by EVM.
	errDecryptedRejectedByEVM = errors.New("decrypted transaction rejected by EVM")
)

// errShutdown represents an error caused by engine shutdown initiated by user.
var errShutdown = errors.New("shutdown detected")

// DBFT is the proof-of-authority consensus engine.
type DBFT struct {
	messages chan Payload
	// Broadcast is a callback which is called to notify the dBFT service
	// about a new consensus payload to be sent.
	broadcast func(m *dbftproto.Message) error

	// requestBlobs is a callback which requests the missing blob sidecar parts from neighbor nodes.
	// Incoming sidecar parts are checked against prepareRequest-level map of
	// missing sidecar part hashes. If a subsequent incoming sidecar part was
	// found, then it'll be sent to the buffered blobEvents channel.
	requestBlobs func(hashed []common.Hash)
	blobCbList   atomic.Value
	blobSub      event.Subscription
	blobEvents   chan []common.Hash

	// Post-quantum Anti-MEV sidecar fetcher, event channel, and committee cache.
	requestPQSidecars func(hashes []common.Hash)
	pqSidecarCbList   atomic.Value
	pqSidecarSub      event.Subscription
	pqSidecarEvents   chan []common.Hash
	pqCommitteeMu     sync.RWMutex
	pqCommitteeCache  map[uint32]*pqtpke.CommitteePublicKey
	pqKemRegLastBlock atomic.Uint64

	// various chain/mempool events and subscription management:
	chainHeadSub    event.Subscription
	chainHeadEvents chan core.ChainHeadEvent
	syncingSub      event.Subscription
	syncingEvents   chan bool
	syncing         func() bool

	config  *config        // Consensus engine configuration parameters
	db      ethdb.Database // Backing chain database for persisting ExtraV3 commit witnesses
	zkFiles *zkFiles       // ZK-DKG configuration parameters

	commitWitnessOnce  sync.Once
	commitWitnesses    *lru.Cache[common.Hash, []byte]
	fetchCommitWitness func(hash common.Hash, verify func([]byte) bool) []byte

	signer       common.Address      // Ethereum address of the signing key
	signFn       SignerFn            // Signer function to authorize hashes with
	amevKeystore *antimev.KeyStore   // legacy BLS anti-MEV keystore (optional after NeoXPQAMEV)
	pqKeystore   *antimev.PQKeyStore // standalone post-quantum ML-KEM-768 keystore
	lock         sync.RWMutex        // Protects signer, signFn, amevKeystore, and pqKeystore fields

	envelopeFeed event.Feed              // Event feed for new Envelopes
	blockFeed    event.Feed              // Event feed for new Blocks
	scope        event.SubscriptionScope // Subscription scope for dBFT events

	dbft             *dbft.DBFT[common.Hash, *types.Transaction]
	lifecycleMu      sync.Mutex
	dbftStarted      atomic.Bool
	closed           atomic.Bool
	closeOnce        sync.Once
	status           atomic.Pointer[dbftproto.NodeInfo]
	eventLoopRunning atomic.Bool
	wg               sync.WaitGroup
	blockQueue       *blockQueue

	// lastTimestamp, lastIndex and lastBlockHash are updated on every new header
	// received from dBFT or from chain. These fields have exactly those type
	// that Eth offers, thus, they need to be converted before feeding to dBFT.
	lastTimestamp uint64 // in seconds, like Eth requires.
	lastIndex     uint64
	lastBlockHash common.Hash
	// lastBlockSealHash is a honest seal hash of the last block received either from
	// dBFT or from chain. It holds bytes of either Kechaak256 hash (in case if
	// multisignature is used for block signing) or G2 point on BLS12381 (in case if
	// threshold signature is used for block signing).
	lastBlockSealHash []byte
	lastBlockExtra    dbftutil.Extra

	// lastProposal holds the latest proposal submitted to dBFT by miner. It is updated
	// irrespectively and concurrently to dBFT process, thus, access should be protected
	// by mutex.
	lastProposalLock sync.RWMutex
	lastProposal     *types.Block

	// sealingProposal holds current proposal dBFT is working on. It's not protected by
	// mutex since every access point is controlled by eventLoop, thus, not concurrent.
	sealingProposal     *types.Header
	sealingTransactions types.Transactions
	refreshProposal     func() error

	// sealingState, sealingBlock and sealingReceipts are Primary-only set of fields got
	// after sealingProposal construction and processing. These fields are not protected
	// by mutex since every access point is controlled by eventLoop. These fields must
	// not be accessed if the node is a backup.
	sealingState    *state.StateDB
	sealingBlock    *types.Block
	sealingReceipts types.Receipts

	// chain and mempool instances needed for proper dBFT callbacks functioning.
	chain        ChainHeaderReader
	beacon       Beacon
	pendingCache beaconCache

	// signerConfig is a types.Signer used to retrieve transactions signer
	// irrespectively of the chain's height.
	signerConfig types.Signer

	// Channels used for graceful engine shutdown.
	quit chan struct{}

	// various native contract APIs that dBFT uses.
	backend ethapi.Backend
	txAPI   *ethapi.TransactionAPI
	// staticPool is a legacy pool instance for decrypted transaction verification,
	// which is initialized once per height at postBlock callback. It should be reset
	// before any reusage at the same height.
	staticPool *legacypool.LegacyPool

	// The fields below are for testing only
	fakeDiff bool // Skip difficulty verifications

	// The fields for dkg
	dkgSnapshot       *snapshot
	dkgTaskExecutorCh chan *taskList
	dkgTaskWatcherCh  chan *taskList
}

// config represents Engine configuration.
type config struct {
	*params.DBFTConfig
	dkgEnablingHeight      int64
	antiMEVEnablingHeight  int64
	enforceECDSASignatures bool
	logLevel               *zap.AtomicLevel
}

// zkFiles represents ZK-DKG configuration about R1CS and PK files.
type zkFiles struct {
	// ZK-DKG required parameter files.
	oneMsgR1CSPath         string
	twoMsgR1CSPath         string
	sevenMsgR1CSPath       string
	oneMsgProvingKeyPath   string
	twoMsgProvingKeyPath   string
	sevenMsgProvingKeyPath string
}

// New creates a DBFT proof-of-authority consensus engine with the initial
// signers set to the ones provided by the user.
func New(chainCfg *params.ChainConfig, db ethdb.Database) (*DBFT, error) {
	cfg := &config{
		DBFTConfig:            chainCfg.DBFT,
		dkgEnablingHeight:     -1,
		antiMEVEnablingHeight: -1,
	}
	if cfg.DBFTConfig == nil {
		return nil, errors.New("missing dBFT consensus configuration")
	}
	if cfg.SecondsPerBlock == 0 {
		return nil, errors.New("zero-period dBFT chain is not supported")
	}
	if cfg.Coinbase == (common.Address{}) {
		return nil, errors.New("empty dBFT Coinbase is not allowed, need to specify mining rewards receiver")
	}
	if len(cfg.StandByValidators) == 0 {
		return nil, errors.New("empty StandByValidators in dBFT config")
	}
	// Set any missing consensus parameters to their defaults
	bftCfg := *cfg.DBFTConfig
	// Sort validators once to reuse the sorted list in getNextConsensus.
	// Do not change configured committee.
	bftCfg.StandByValidators = slices.Clone(cfg.StandByValidators)
	slices.SortFunc(bftCfg.StandByValidators, common.Address.Cmp)
	cfg.DBFTConfig = &bftCfg

	if chainCfg.NeoXDKGBlock != nil {
		cfg.dkgEnablingHeight = chainCfg.NeoXDKGBlock.Int64()
	}
	if chainCfg.NeoXAMEVBlock != nil {
		cfg.antiMEVEnablingHeight = chainCfg.NeoXAMEVBlock.Int64()
	}
	c := &DBFT{
		config:          cfg,
		db:              db,
		commitWitnesses: lru.NewCache[common.Hash, []byte](commitWitnessCacheSize),
		signerConfig:    types.LatestSigner(chainCfg),

		messages:        make(chan Payload, msgsChCap),
		blobEvents:      make(chan []common.Hash, blobSubCap),
		pqSidecarEvents: make(chan []common.Hash, blobSubCap),
		chainHeadEvents: make(chan core.ChainHeadEvent, 2),
		syncingEvents:   make(chan bool, 16),

		quit: make(chan struct{}),

		dkgSnapshot:       NewSnapshot(),
		dkgTaskExecutorCh: make(chan *taskList, 2), // The maximum number of task lists per epoch is 3
		dkgTaskWatcherCh:  make(chan *taskList, 2),
	}
	c.blockQueue = newBlockQueue(&c.blockFeed)

	var err error
	logger, logLevel, err := buildLogger()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize dBFT logger: %w", err)
	}
	c.config.logLevel = logLevel
	dbftCfg := []func(*dbft.Config[common.Hash, *types.Transaction]){
		dbft.WithTimer[common.Hash, *types.Transaction](timer.New()),
		dbft.WithLogger[common.Hash, *types.Transaction](logger),
		dbft.WithTimePerBlock[common.Hash, *types.Transaction](func() time.Duration { return time.Duration(bftCfg.SecondsPerBlock) * time.Second }),
		dbft.WithGetKeyPair[common.Hash, *types.Transaction](c.getKeyPairCb),
		dbft.WithCurrentHeight[common.Hash, *types.Transaction](c.currentHeightCb),
		dbft.WithCurrentBlockHash[common.Hash, *types.Transaction](c.currentBlockHashCb),
		dbft.WithGetValidators[common.Hash, *types.Transaction](c.getValidatorsCb),
		dbft.WithProcessBlock[common.Hash, *types.Transaction](c.processBlockCb),
		dbft.WithNewBlockFromContext[common.Hash, *types.Transaction](c.newBlockFromContextCb),
		dbft.WithWatchOnly[common.Hash, *types.Transaction](func() bool { return false }),
		dbft.WithGetVerified[common.Hash, *types.Transaction](c.getVerifiedCb),
		dbft.WithRequestTx[common.Hash, *types.Transaction](c.requestTxCb),
		dbft.WithStopTxFlow[common.Hash, *types.Transaction](c.stopTxFlowCb),
		dbft.WithNewConsensusPayload[common.Hash, *types.Transaction](c.newConsensusPayloadCb),
		dbft.WithNewPrepareRequest[common.Hash, *types.Transaction](c.newPrepareRequestCb),
		dbft.WithNewCommit[common.Hash, *types.Transaction](c.newCommitCb),
		dbft.WithNewPrepareResponse[common.Hash, *types.Transaction](c.newPrepareResponseCb),
		dbft.WithNewChangeView[common.Hash, *types.Transaction](c.newChangeViewCb),
		dbft.WithNewRecoveryRequest[common.Hash, *types.Transaction](c.newRecoveryRequestCb),
		dbft.WithNewRecoveryMessage[common.Hash, *types.Transaction](c.newRecoveryMessageCb),
		dbft.WithVerifyPrepareResponse[common.Hash, *types.Transaction](func(_ dbft.ConsensusPayload[common.Hash, *types.Transaction]) error { return nil }),
		dbft.WithVerifyCommit[common.Hash, *types.Transaction](c.verifyCommitCb),
		dbft.WithVerifyPrepareRequest[common.Hash, *types.Transaction](c.verifyPrepareRequestCb),
		dbft.WithVerifyBlock[common.Hash, *types.Transaction](c.verifyBlockCb),
		dbft.WithBroadcast[common.Hash, *types.Transaction](c.broadcastCb),
		dbft.WithAntiMEVExtensionEnablingHeight[common.Hash, *types.Transaction](c.config.antiMEVEnablingHeight),
	}
	if c.config.antiMEVEnablingHeight >= 0 {
		dbftCfg = append(dbftCfg,
			dbft.WithNewPreCommit[common.Hash, *types.Transaction](c.newPreCommitCb),
			dbft.WithVerifyPreCommit[common.Hash, *types.Transaction](c.verifyPreCommitCb),
			dbft.WithNewPreBlockFromContext[common.Hash, *types.Transaction](c.newPreBlockFromContextCb),
			dbft.WithVerifyPreBlock[common.Hash, *types.Transaction](c.verifyPreBlockCb),
			dbft.WithProcessPreBlock(c.processPreBlockCb))
	}
	c.dbft, err = dbft.New[common.Hash, *types.Transaction](dbftCfg...)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize dBFT: %w", err)
	}

	return c, nil
}

// buildLogger builds zap logger for dbft library events logging with Info level
// used as a default.
func buildLogger() (*zap.Logger, *zap.AtomicLevel, error) {
	cc := zap.NewProductionConfig()
	cc.DisableCaller = true
	cc.DisableStacktrace = true
	cc.EncoderConfig.EncodeDuration = zapcore.StringDurationEncoder
	cc.EncoderConfig.EncodeLevel = zapcore.CapitalLevelEncoder
	cc.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	cc.Encoding = "console"
	cc.Level = zap.NewAtomicLevelAt(zapcore.InfoLevel)
	cc.Sampling = nil

	log, err := cc.Build()
	return log, &cc.Level, err
}

// getKeyPairCb is a dbft library setting callback.
func (c *DBFT) getKeyPairCb(keys []dbft.PublicKey) (int, dbft.PrivateKey, dbft.PublicKey) {
	c.lock.RLock()
	signer, signFn, ks, pqKS := c.signer, c.signFn, c.amevKeystore, c.pqKeystore
	c.lock.RUnlock()

	// Bail out if we're unauthorized to sign a block
	for i, validator := range keys {
		if validator.(*PublicKey).Account.Cmp(signer) == 0 {
			s := &Signer{
				Signer:       signer,
				SignFn:       signFn,
				AmevKeystore: ks,
				PQKeystore:   pqKS,
			}
			return i,
				s,
				validator // This "public key" is not used by dBFT in any way, but we can provide it, so let it be here.
		}
	}

	return -1, nil, nil
}

// currentHeightCb is a dbft library setting callback. Consensus engine doesn't have
// access to the blockchain at the moment of call to constructor. Thus, we use `lastIndex`
// field cached in the service.
func (c *DBFT) currentHeightCb() uint32 {
	return uint32(c.lastIndex)
}

// currentBlockHashCb is a dbft library setting callback. Consensus engine doesn't have
// access to the blockchain at the moment of call to constructor. Thus, we use `lastBlockHash`
// field cached in the service.
func (c *DBFT) currentBlockHashCb() common.Hash {
	return c.lastBlockHash
}

// getValidatorsCb is a dbft library setting callback.
func (c *DBFT) getValidatorsCb(txs ...*types.Transaction) []dbft.PublicKey {
	if c.lastBlockHash.Cmp(common.Hash{}) == 0 {
		// Program bug.
		panic("last block hash wasn't initialized")
	}

	var (
		pKeys []common.Address
		err   error
	)
	if txs == nil {
		// GetValidatorsSortedByBlockNumber is used by dbft to fill the list of
		// block's validators, thus should return validators from the current
		// epoch without recalculation.
		pKeys, err = c.backend.GetValidatorsSortedByBlockNumber(c.lastIndex)
	}
	// GetValidatorsSortedByState is used by dbft to fill block's
	// NextConsensus field, but DBFT doesn't provide WithGetConsensusAddress
	// callback and fills NextConsensus by itself via WithNewBlockFromContext
	// callback. Thus, leave pKeys empty if txes != nil.
	if err != nil {
		// Program bug.
		panic(fmt.Errorf("failed to retrieve next block validators: %w", err))
	}
	res := make([]dbft.PublicKey, len(pKeys))
	for i, s := range pKeys {
		res[i] = &PublicKey{
			Account: s,
		}
	}
	return res
}

// processBlockCb is a dbft library setting callback.
func (c *DBFT) processBlockCb(b dbft.Block[common.Hash, *types.Transaction]) error {
	dbftBlock := b.(*Block)
	if uint64(dbftBlock.Index()) <= c.lastIndex {
		return nil
	}
	if dbftBlock.state == nil {
		// We're toast, proposal was invalid (likely just outdated), the node doesn't have relevant
		// block state, hence can't continue block processing. In good scenario (if proposal is valid but outdated)
		// new block arrival will trigger dBFT initialization at new height, hence don't stop the node immediately.
		log.Warn("can't process block due to missing state: proposal verification failed")
		return nil
	}

	// Avoid copying and may safely change the block itself, as this part
	// of code is guaranteed to be called once by dBFT.
	var pub *tpke.PublicKey
	if c.chain.Config().IsNeoXAMEV(dbftBlock.header.Number) && !c.chain.Config().IsNeoXPQAMEV(dbftBlock.header.Number) {
		c.lock.RLock()
		ks := c.amevKeystore
		c.lock.RUnlock()
		if ks != nil {
			pub, _ = ks.GlobalPublicKey()
		}
	}
	witness, err := c.getBlockWitness(pub, dbftBlock)
	if err != nil {
		var count int
		for _, cm := range c.dbft.Context.CommitPayloads {
			if cm != nil && cm.ViewNumber() == c.dbft.Context.ViewNumber {
				count++
			}
		}
		if !errors.Is(err, antimev.ErrSigAggregation) || count == c.dbft.N() {
			log.Error("failed to aggregate block witness", "height", dbftBlock.header.Number, "view", c.dbft.Context.ViewNumber, "commits", count, "error", err)
		}
		// Not enough valid shares or transient witness error; return error so dBFT does not mark block processed.
		return fmt.Errorf("failed to construct block witness: %w", err)
	}
	header := types.CopyHeader(dbftBlock.header)
	isV3 := dbftutil.IsExtraV3(header.Extra)
	if !isV3 {
		header.Extra = append(header.Extra, witness...) // Extra version isn't changed, validators addresses and signatures are added.
	}
	state := dbftBlock.state.Copy()
	block := types.NewBlockWithHeader(header).WithBody(types.Body{Transactions: dbftBlock.transactions, Uncles: nil, Withdrawals: dbftBlock.withdrawals})
	if isV3 {
		// ExtraV3 keeps header.Extra immutable after Commit so BlockHash(H) is
		// 100% deterministic across all validators regardless of Commit order.
		// Attach the Commit witness off-header for tip verification; persist it
		// only after PutBlock succeeds (or the canonical block is already present).
		block = block.WithCommitWitness(witness)
	}

	// Attach the computed block access list so it gets persisted alongside the
	// block. The validator has already verified the hash matches the header.
	// BAL is only meaningful from Amsterdam onward; skip pre-Amsterdam blocks
	// to avoid persisting and serving empty BALs over the network.
	if dbftBlock.accessList != nil && block.AccessList() == nil && c.chain.Config().IsAmsterdam(block.Number(), block.Time()) {
		block = block.WithAccessListUnsafe(dbftBlock.accessList)
	}

	// Firstly, notify chain about new block.
	if err := c.blockQueue.PutBlock(block); err != nil {
		// The block might already have been added via regular network sync.
		// If it is not on the canonical chain, return an error so dBFT does not
		// mark the height processed and deadlock waiting for chainHeadEvents.
		if h := c.chain.GetHeaderByNumber(block.Number().Uint64()); h == nil {
			log.Warn("error on enqueue block", "number", block.NumberU64(), "hash", block.Hash(), "error", err.Error())
			return fmt.Errorf("failed to enqueue block %d (%s): %w", block.NumberU64(), block.Hash(), err)
		}
	}

	if isV3 {
		c.SaveCommitWitness(block.Hash(), witness)
	}
	c.postBlock(block.Header(), state)
	c.cleanupConfirmedPQSidecars(dbftBlock.pqSidecarHashes)
	return nil
}

// newBlockFromContextCb is a dbft library setting callback.
func (c *DBFT) newBlockFromContextCb(ctx *dbft.Context[common.Hash, *types.Transaction]) dbft.Block[common.Hash, *types.Transaction] {
	if !c.chain.Config().IsNeoXAMEV(big.NewInt(int64(ctx.BlockIndex))) {
		prepareReq := ctx.PreparationPayloads[ctx.PrimaryIndex]
		if prepareReq == nil {
			panic("can't create new block from context: prepare request is nil")
		}
		// Reuse PreBlock helper to avoid code duplications.
		pre := c.newPreBlockFromContext(prepareReq.GetPrepareRequest().(*prepareRequest).SealingProposal)
		res := &Block{
			isLegacy:    true,
			header:      pre.header,
			withdrawals: pre.withdrawals,
		}

		// If we're primary, then reuse sealing state got after PrepareRequest
		// construction if it matches the current block height.
		if ctx.IsPrimary() && c.sealingBlock != nil && c.sealingState != nil && c.sealingBlock.NumberU64() == uint64(ctx.BlockIndex) {
			res.state = c.sealingState
			res.receipts = c.sealingReceipts
			res.accessList = c.sealingBlock.AccessList()
		}
		return res
	}
	pre := ctx.PreBlock().(*PreBlock)

	// Short path if we're primary and there's no Envelopes in the block:
	// reuse state got after PrepareRequest construction if it matches current height.
	if ctx.IsPrimary() && pre.finalState == nil && c.sealingBlock != nil && c.sealingState != nil && c.sealingBlock.NumberU64() == uint64(ctx.BlockIndex) {
		return &Block{
			header:              c.sealingBlock.Header(),
			withdrawals:         c.sealingBlock.Withdrawals(),
			transactions:        c.sealingBlock.Transactions(),
			accessList:          c.sealingBlock.AccessList(),
			localSignatureBytes: nil,
			state:               c.sealingState,
			receipts:            c.sealingReceipts,
			pqSidecarHashes:     collectPQSidecarHashes(c.sealingBlock.Transactions()),
		}
	}

	if pre.finalState == nil {
		// We're toast, proposal was invalid (likely just outdated) or the node can't construct the proposal
		// due to missing transactions (in case of watch-only node). The node doesn't have relevant
		// block state, hence can't continue consensus. In good scenario (if proposal is valid but outdated)
		// new block arrival will trigger dBFT initialization at new height, hence don't stop the node immediately.
		if c.dbft.Context.WatchOnly() {
			log.Info("can't construct block on watch-only node: proposal verification wasn't performed due to missing transactions; waiting for the block from the network")
		} else {
			log.Warn("can't construct block due to missing state: proposal verification failed")
		}
		return nil
	}

	// Manually update header's fields based on fresh state. Avoid changing
	// the original PreBlock.
	finalBlock := &PreBlock{
		header:                 pre.header,
		transactions:           pre.finalTransactions,
		withdrawals:            pre.withdrawals,
		dkgRound:               pre.dkgRound,
		enforceECDSASignatures: c.config.enforceECDSASignatures,
	}
	ethBlock := finalBlock.ToEthBlock()
	h := ethBlock.Header()
	h.GasUsed = pre.finalGASUsed
	multisig, threshold := c.getNextConsensus(h, pre.finalState)
	if dbftutil.IsExtraV3(h.Extra) {
		// ExtraV3 stores [0x03 | sigScheme | ECDSA NextConsensus | LastCommit(H-1)]
		// and mirrors ECDSA NextConsensus in MixDigest under ExtraV3ECDSAScheme.
		h.MixDigest = multisig
		var lastCommit []byte
		if len(h.Extra) > dbftutil.HashableExtraV3Len {
			lastCommit = h.Extra[dbftutil.HashableExtraV3Len:]
		}
		extra := make([]byte, 0, dbftutil.HashableExtraV3Len+len(lastCommit))
		extra = append(extra, byte(dbftutil.ExtraV3), byte(dbftutil.ExtraV3ECDSAScheme))
		extra = append(extra, multisig.Bytes()...)
		extra = append(extra, lastCommit...)
		h.Extra = extra
	} else {
		// treshold may be empty if some error occurs during calculation. Don't
		// check it, we always have multisig as a backup scheme.
		h.MixDigest = threshold
		h.Extra = append(h.Extra[:dbftutil.ExtraVersionLen+dbftutil.ExtraV1SignatureSchemeLen], multisig.Bytes()...)
	}

	// Update state root, transactions root, receipts hash and bloom.
	body := types.Body{Transactions: pre.finalTransactions, Withdrawals: ethBlock.Withdrawals()}

	// Apply the consensus-specific post-transaction changes
	c.Finalize(c.chain, h, pre.finalState, &body)

	// Assemble the block for delivery.
	res := core.AssembleBlock(c.chain, h, pre.finalState, &body, pre.finalReceipts, pre.finalBal)

	return &Block{
		header:              res.Header(),
		withdrawals:         res.Withdrawals(),
		transactions:        res.Transactions(),
		accessList:          res.AccessList(),
		localSignatureBytes: nil,
		state:               pre.finalState,
		receipts:            pre.finalReceipts,
		pqSidecarHashes:     pre.confirmedPQSidecarHashes,
	}
}

// getVerifiedCb is a dbft library setting callback.
func (c *DBFT) getVerifiedCb() []*types.Transaction {
	// Check the sealing proposal, because c.sealingTransactions may be nil
	// in case of missing pending transactions, and it's OK.
	if c.sealingProposal == nil {
		// Program bug.
		panic("missing pending sealing work")
	}
	return c.sealingTransactions
}

// requestTxCb is a dbft library setting callback.
func (c *DBFT) requestTxCb(misses iter.Seq[common.Hash]) {
	// Retrieve versionedHashes of missing blobs and hashes of missing PQ sidecars
	// based on PrepareRequest data.
	ctx := c.dbft.Context
	pReq := ctx.PreparationPayloads[ctx.PrimaryIndex]
	if pReq == nil {
		return
	}
	req := pReq.GetPrepareRequest().(*prepareRequest)
	seenBlobs := make(map[common.Hash]struct{}, len(req.missingBlobs))
	seenPQ := make(map[common.Hash]struct{}, len(req.missingPQSidecars))
	missingBlobs := make([]common.Hash, 0, len(req.missingBlobs))
	missingPQ := make([]common.Hash, 0, len(req.missingPQSidecars))
	for h := range misses {
		idx, ok := req.missingTxs[h]
		if !ok {
			continue
		}
		tx := req.Txs[idx]
		if tx.Type() == types.BlobTxType {
			for _, bh := range tx.BlobHashes() {
				if _, stillMissing := req.missingBlobs[bh]; !stillMissing {
					continue
				}
				if _, dup := seenBlobs[bh]; dup {
					continue
				}
				seenBlobs[bh] = struct{}{}
				missingBlobs = append(missingBlobs, bh)
			}
		} else if hdr, err := antimev.DecodeEnvelopeV2(tx); err == nil {
			if _, stillMissing := req.missingPQSidecars[hdr.SidecarHash]; !stillMissing {
				continue
			}
			if _, dup := seenPQ[hdr.SidecarHash]; dup {
				continue
			}
			seenPQ[hdr.SidecarHash] = struct{}{}
			missingPQ = append(missingPQ, hdr.SidecarHash)
		}
	}

	// Publish filter lists BEFORE re-checking pendingCache to close the TOCTOU
	// lost-wakeup window for blobs/sidecars that arrived between
	// processMissingTransactions and requestTxCb.
	c.blobCbList.Store(missingBlobs)
	c.pqSidecarCbList.Store(missingPQ)

	var (
		arrivedBlobs      []common.Hash
		stillMissingBlobs []common.Hash
		arrivedPQ         []common.Hash
		stillMissingPQ    []common.Hash
	)
	if c.pendingCache != nil {
		for _, bh := range missingBlobs {
			if c.pendingCache.HasBlobs([]common.Hash{bh}) {
				arrivedBlobs = append(arrivedBlobs, bh)
			} else {
				stillMissingBlobs = append(stillMissingBlobs, bh)
			}
		}
		for _, sh := range missingPQ {
			if c.pendingCache.HasPQSidecars([]common.Hash{sh}) {
				arrivedPQ = append(arrivedPQ, sh)
			} else {
				stillMissingPQ = append(stillMissingPQ, sh)
			}
		}
	} else {
		stillMissingBlobs = missingBlobs
		stillMissingPQ = missingPQ
	}

	if len(arrivedBlobs) > 0 {
		select {
		case c.blobEvents <- arrivedBlobs:
		default:
		}
	}
	if len(stillMissingBlobs) > 0 && c.requestBlobs != nil {
		c.requestBlobs(stillMissingBlobs)
	}
	if len(arrivedPQ) > 0 {
		select {
		case c.pqSidecarEvents <- arrivedPQ:
		default:
		}
	}
	if len(stillMissingPQ) > 0 && c.requestPQSidecars != nil {
		c.requestPQSidecars(stillMissingPQ)
	}
}

// stopTxFlowCb is a dbft library setting callback.
func (c *DBFT) stopTxFlowCb() {
	c.blobCbList.Store([]common.Hash{})
	c.pqSidecarCbList.Store([]common.Hash{})
}

// newPrepareRequestCb is a dbft library setting callback.
func (c *DBFT) newPrepareRequestCb(ts uint64, nonce uint64, txs []*types.Transaction) dbft.PrepareRequest[common.Hash, *types.Transaction] {
	var req = new(prepareRequest)
	if c.sealingProposal == nil {
		panic("bug: sealing proposal is not initialized")
	}

	// Recalculate block state provided by miner and update sealing proposal if context-related
	// block fields were changed.
	dbftBlock := c.newPreBlockFromContext(c.sealingProposal)
	dbftBlock.transactions = c.sealingTransactions
	ethBlock := dbftBlock.ToEthBlock()

	state, result, err := c.chain.ProcessState(context.Background(), ethBlock, nil)
	if err != nil {
		log.Crit("failed to process state from proposal",
			"err", err,
			"number", ethBlock.NumberU64(),
			"seal hash", c.SealHash(ethBlock.Header()),
			"parent hash", ethBlock.ParentHash().String(),
			"intermediate merkle root", ethBlock.Root(),
			"coinbase", ethBlock.Coinbase().String(),
			"gas limit", ethBlock.GasLimit(),
			"gas used", ethBlock.GasUsed(),
			"difficulty", ethBlock.Difficulty().String(),
			"mix digest", ethBlock.MixDigest().String(),
			"nonce", ethBlock.Nonce(),
			"time", ethBlock.Time(),
			"uncle hash", ethBlock.UncleHash().String(),
			"txs", len(ethBlock.Transactions()))
	}

	header := ethBlock.Header()
	header.GasUsed = result.GasUsed
	multisig, threshold := c.getNextConsensus(header, state)
	if c.chain.Config().IsNeoXPQAMEV(header.Number) {
		header.MixDigest = multisig
		var lastCommit []byte
		if header.Number.Sign() > 0 {
			parent := c.chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
			if parent != nil && parent.Number.Sign() > 0 && dbftutil.IsExtraV3(parent.Extra) {
				lastCommit = c.fetchParentCommitWitness(parent)
				if len(lastCommit) == 0 {
					log.Warn("Missing commit witness for ExtraV3 parent block when building PrepareRequest",
						"height", header.Number.Uint64(),
						"parent", header.ParentHash)
				}
			}
		}
		extra := make([]byte, 0, dbftutil.HashableExtraV3Len+len(lastCommit))
		extra = append(extra, byte(dbftutil.ExtraV3), byte(dbftutil.ExtraV3ECDSAScheme))
		extra = append(extra, multisig.Bytes()...)
		extra = append(extra, lastCommit...)
		header.Extra = extra
	} else {
		if c.chain.Config().IsNeoXAMEV(new(big.Int).Add(header.Number, bigOne)) {
			header.MixDigest = threshold
		} else {
			header.MixDigest = multisig
		}

		// Enforce V1 signing scheme startign from NeoXAMEV+1 height to be able to
		// use block signature fallback mechanism starting from NeoXAMEV height.
		if c.chain.Config().IsNeoXAMEV(new(big.Int).Add(header.Number, bigOne)) {
			header.Extra = append(header.Extra[:dbftutil.ExtraVersionLen+dbftutil.ExtraV1SignatureSchemeLen], multisig.Bytes()...)
		}
	}

	// Update state root, transactions root, receipts hash and bloom.
	body := types.Body{Transactions: dbftBlock.transactions, Withdrawals: ethBlock.Withdrawals()}
	// Apply the consensus-specific post-transaction changes
	c.Finalize(c.chain, header, state, &body)

	// Assemble the block for delivery.
	bal, _ := result.EncodedAccessList()
	res := core.AssembleBlock(c.chain, header, state, &body, result.Receipts, bal)

	c.sealingProposal = res.Header()
	c.sealingState = state
	c.sealingBlock = res
	c.sealingReceipts = result.Receipts

	req.SealingProposal = c.sealingProposal
	if len(c.lastBlockSealHash) == common.HashLength {
		req.ParentSealHashV0.SetBytes(c.lastBlockSealHash)
	}
	req.ParentExtra = c.lastBlockExtra
	req.Txs = txs
	if c.chain.Config().IsNeoXPQAMEV(header.Number) {
		c.pinActivePQSidecars(dbftBlock.transactions)
	}

	return req
}

// newCommitCb is a dbft library setting callback.
func (c *DBFT) newCommitCb(sig []byte) dbft.Commit {
	res := new(commit)
	res.signature = slices.Clone(sig)
	res.version = c.getBlockExtraVersion(big.NewInt(int64(c.dbft.Context.BlockIndex)))
	return res
}

// newPrepareResponseCb is a dbft library setting callback.
func (c *DBFT) newPrepareResponseCb(prepH common.Hash) dbft.PrepareResponse[common.Hash] {
	return &prepareResponse{
		PreparationHashExt: prepH,
	}
}

// newChangeViewCb is a dbft library setting callback.
func (c *DBFT) newChangeViewCb(newView byte, reason dbft.ChangeViewReason, ts uint64) dbft.ChangeView {
	return &changeView{
		newViewNumber: newView,
		ReasonExt:     reason,
		TimestampExt:  ts,
	}
}

// newRecoveryRequestCb is a dbft library setting callback.
func (c *DBFT) newRecoveryRequestCb(ts uint64) dbft.RecoveryRequest {
	return &recoveryRequest{
		TimestampExt: ts,
	}
}

// newRecoveryMessageCb is a dbft library setting callback.
func (c *DBFT) newRecoveryMessageCb() dbft.RecoveryMessage[common.Hash, *types.Transaction] {
	h := big.NewInt(int64(c.dbft.Context.BlockIndex))
	r := &recoveryMessage{
		version: c.getBlockExtraVersion(h),
	}
	return r
}

// verifyPreCommitCb is a dbft library setting callback.
func (c *DBFT) verifyPreCommitCb(p dbft.ConsensusPayload[common.Hash, *types.Transaction]) error {
	pc := p.GetPreCommit().(*preCommit)
	if !pc.cached {
		if err := pc.decodeCached(); err != nil {
			return fmt.Errorf("invalid preCommit payload: %w", err)
		}
	}
	h := big.NewInt(int64(p.Height()))
	expectedVer := antimev.EnvelopeVersionV1
	if c.chain != nil && c.chain.Config().IsNeoXPQAMEV(h) {
		expectedVer = antimev.EnvelopeVersionV2
	}
	if got := pc.Version(); got != expectedVer {
		return fmt.Errorf("unexpected preCommit envelope version at height %d: expected %d, got %d", p.Height(), expectedVer, got)
	}
	return nil
}

// verifyCommitCb is a dbft library setting callback.
func (c *DBFT) verifyCommitCb(p dbft.ConsensusPayload[common.Hash, *types.Transaction]) error {
	cc := p.GetCommit().(*commit)
	h := big.NewInt(int64(p.Height()))

	if expected := c.getBlockExtraVersion(h); cc.version != expected {
		return fmt.Errorf("%w: expected %d, got %d", dbftutil.ErrUnexpectedExtraVersion, expected, cc.version)
	}

	var (
		expectedLen int
		v           = cc.version
		isAMEV      = c.chain.Config().IsNeoXAMEV(h)
	)
	switch v {
	case dbftutil.ExtraV0, dbftutil.ExtraV3:
		expectedLen = crypto.SignatureLength
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		if c.config.enforceECDSASignatures || (!isAMEV && c.chain.Config().IsNeoXAMEV(new(big.Int).Add(h, bigOne))) {
			expectedLen = crypto.SignatureLength
		} else {
			expectedLen = tpke.SignatureShareLen
		}
	default:
		return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, cc.version)
	}
	if len(cc.signature) != expectedLen {
		return fmt.Errorf("invalid signature length: expected %d, got %d", expectedLen, len(cc.signature))
	}

	// Update share cache for TPKE commits.
	if expectedLen == tpke.SignatureShareLen {
		_, err := cc.share()
		if err != nil {
			return fmt.Errorf("invalid commit: %w", err)
		}
	}

	return nil
}

// verifyPrepareRequestCb is a dbft library setting callback.
func (c *DBFT) verifyPrepareRequestCb(p dbft.ConsensusPayload[common.Hash, *types.Transaction]) error {
	req := p.GetPrepareRequest().(*prepareRequest)
	if req.SealingProposal == nil || req.SealingProposal.Number == nil || req.SealingProposal.Number.Sign() <= 0 || !req.SealingProposal.Number.IsUint64() {
		return errors.New("failed to verify PrepareRequest: invalid sealing proposal")
	}
	if req.SealingProposal.Number.Uint64() != uint64(c.dbft.BlockIndex) {
		return fmt.Errorf("failed to verify PrepareRequest: proposal height %d does not match expected %d", req.SealingProposal.Number.Uint64(), c.dbft.BlockIndex)
	}
	// Do not verify MixDigest since it depends on block state and will be verified once all transactions
	// are fetched.
	parent := c.chain.GetBlockByNumber(req.SealingProposal.Number.Uint64() - 1)
	if parent == nil {
		return fmt.Errorf("no parent found for height %d", req.SealingProposal.Number.Uint64()-1)
	}
	parentHeader := parent.Header()
	err := c.verifyHeader(c.chain, req.SealingProposal, []*types.Header{parentHeader}, false)
	if err != nil {
		return fmt.Errorf("invalid header: %w", err)
	}

	// A separate check for post-NeoXAMEV block signing scheme since it depends
	// on runtime node configuration.
	extra := dbftutil.Extra(req.SealingProposal.Extra)
	if c.chain.Config().IsNeoXAMEV(req.SealingProposal.Number) && (extra.Version() == dbftutil.ExtraV1 || extra.Version() == dbftutil.ExtraV2) {
		var expected = dbftutil.ExtraV1ThresholdScheme
		if c.config.enforceECDSASignatures {
			expected = dbftutil.ExtraV1ECDSAScheme
		}
		if extra.SignatureScheme() != expected {
			return fmt.Errorf("%w: expected %d, got %d", dbftutil.ErrUnexpectedBlockSignatureScheme, expected, extra.SignatureScheme())
		}
	}

	if req.SealingProposal.ParentHash != c.lastBlockHash {
		if dbftutil.IsExtraV3(c.lastBlockExtra) {
			return fmt.Errorf("invalid parent hash for ExtraV3 parent block: expected %s, got %s", c.lastBlockHash, req.SealingProposal.ParentHash)
		}
		if c.chain.Config().IsNeoXAMEV(new(big.Int).Sub(req.SealingProposal.Number, bigOne)) && c.lastBlockExtra.SignatureScheme() == dbftutil.ExtraV1ThresholdScheme {
			return fmt.Errorf("invalid parent hash after NeoXAMEV with threshold signing scheme: expected %s, got %s", c.lastBlockHash, req.SealingProposal.ParentHash)
		}
		// Genesis block is hard-coded, thus its hash (as a parent hash) must always match
		// the one that prepareRequest declares as a parent hash, otherwise it's an error.
		if c.dbft.BlockIndex <= 1 {
			return fmt.Errorf("invalid parent: expected %s, got %s", c.lastBlockHash, req.SealingProposal.ParentHash)
		}
		var expected common.Hash
		expected.SetBytes(c.lastBlockSealHash)
		if req.ParentSealHashV0 != expected {
			return fmt.Errorf("parent seal hash doesn't match the last block seal hash: expected %s, got %s", expected, req.ParentSealHashV0)
		}
		// Verify proposed parent's signature.
		savedGrandparent := c.chain.GetBlockByNumber(req.SealingProposal.Number.Uint64() - 2)
		if savedGrandparent == nil {
			return errors.New("failed to verify parent: failed to retrieve grandparent from storage")
		}
		err := c.verifyExtra(req.ParentSealHashV0.Bytes(), req.ParentExtra, savedGrandparent.Header().NextConsensus(), savedGrandparent.Extra())
		if err != nil {
			return fmt.Errorf("invalid parent: parent's witness verification failed: %w", err)
		}

		// Verify that updating parent's Extra preserves honestSealHash and yields
		// the exact ParentHash declared in SealingProposal before persisting it.
		updatedParentHeader := types.CopyHeader(parentHeader)
		updatedParentHeader.Extra = req.ParentExtra
		updatedSealHash, err := honestSealHash(updatedParentHeader)
		if err != nil {
			return fmt.Errorf("invalid parent: failed to compute updated parent honest seal hash: %w", err)
		}
		if !bytes.Equal(updatedSealHash, c.lastBlockSealHash) {
			return fmt.Errorf("invalid parent: updated parent honest seal hash mismatch: expected %s, got %s",
				hex.EncodeToString(c.lastBlockSealHash), hex.EncodeToString(updatedSealHash))
		}
		updatedParent := parent.WithSeal(updatedParentHeader)
		if updatedParent.Hash() != req.SealingProposal.ParentHash {
			return fmt.Errorf("invalid parent: updated parent hash %s does not match proposal ParentHash %s",
				updatedParent.Hash(), req.SealingProposal.ParentHash)
		}

		// After that we assume that parent block is totally valid, and it can be inserted to chain.
		// Internal fork resolving mechanism will deal with forks.
		oldHash := c.lastBlockHash
		oldExtra := c.lastBlockExtra
		err = c.blockQueue.PutBlock(updatedParent)
		if err != nil {
			err = fmt.Errorf("failed to enqueue parent with updated extra for height %d (old hash %s, new hash %s): %w",
				req.SealingProposal.Number.Uint64()-1,
				parent.Hash(),
				req.SealingProposal.ParentHash,
				err)
			// This error is critical for further dBFT functioning.
			log.Warn(err.Error())
			return err
		}

		parentHeader = updatedParentHeader
		c.lastBlockHash = req.SealingProposal.ParentHash
		c.lastBlockExtra = req.ParentExtra
		c.dbft.PrevHash = req.SealingProposal.ParentHash

		log.Info("New parent stored",
			"number", parentHeader.Number,
			"old hash", oldHash.String(),
			"new hash", req.SealingProposal.ParentHash.String(),
			"sealhash", req.ParentSealHashV0.String(),
			"old extra", hex.EncodeToString(oldExtra),
			"new extra", hex.EncodeToString(req.ParentExtra))
	}

	if extra.Version() == dbftutil.ExtraV3 {
		if err := c.verifyExtraV3LastCommit(c.chain, req.SealingProposal, []*types.Header{parentHeader}, parentHeader); err != nil {
			return fmt.Errorf("invalid ExtraV3 LastCommit in PrepareRequest: %w", err)
		}
	}

	c.sealingProposal = req.SealingProposal

	// Do not fill c.sealingTransactions. If the node is primary, then sealing txs must be
	// properly filled by this moment from the new miner proposal in Seal (it happens even
	// before the dBFT initialisation for this round). If the node is backup, then
	// sealingTransactions are not needed for proper dBFT functioning (dBFT will collect
	// transactions via internal mechanism in this consensus view).
	c.sealingTransactions = nil
	c.clearSealingState()

	// Pin sidecars referenced by this proposal so TTL/LRU cannot evict them mid-round.
	if c.chain.Config().IsNeoXPQAMEV(req.SealingProposal.Number) {
		c.pinActivePQSidecars(req.Txs)
	}

	// Fill in internal prepareRequest fields.
	c.processMissingTransactions(req)
	return nil
}

// processMissingTransactions iterates through the proposed transactions, filters out
// unknown ones (or in case of blob transactions, unknown sidecar parts) and stores
// the unknown hashes in the prepareRequest.
func (c *DBFT) processMissingTransactions(req *prepareRequest) {
	missingBlobs := make(map[common.Hash]struct{})
	missingPQSidecars := make(map[common.Hash]struct{})
	missingTxs := make(map[common.Hash]int)
	isPQ := c.chain != nil && req.SealingProposal != nil && c.chain.Config().IsNeoXPQAMEV(req.SealingProposal.Number)
	var (
		pqRound          uint32
		pqCommitteeReady bool
	)
	if isPQ && c.pendingCache != nil {
		if c.dkgSnapshot != nil && c.dkgSnapshot.Round > 0 {
			pqRound = uint32(c.dkgSnapshot.Round - 1)
		}
		var (
			parentHeader *types.Header
			parentState  *state.StateDB
		)
		if req.SealingProposal.Number != nil && req.SealingProposal.Number.Sign() > 0 {
			parentNum := req.SealingProposal.Number.Uint64() - 1
			parentHeader = c.chain.GetHeader(req.SealingProposal.ParentHash, parentNum)
			if parentHeader != nil {
				if st, err := c.chain.StateAt(parentHeader.Root, parentHeader.Number, parentHeader.Time); err == nil {
					parentState = st
				}
				if c.backend != nil {
					if onChainRound, err := getRoundNumber(c.backend, parentState, parentHeader); err == nil {
						pqRound = uint32(onChainRound)
					}
				}
			}
		}
		pqCommitteeReady = pqRound > 0 && c.getPQCommittee(pqRound, parentState, parentHeader) != nil
	}
	for i, tx := range req.Txs {
		if isPQ && c.pendingCache != nil {
			if hdr, err := antimev.DecodeEnvelopeV2(tx); err == nil {
				// Only wait for sidecars of current-round V2 envelopes when an active
				// PQ committee exists; epoch-0, cross-epoch, or pre-committee envelopes
				// deterministically fall back to GovReward without decryption.
				if pqCommitteeReady && hdr.Epoch == pqRound && !c.pendingCache.HasPQSidecars([]common.Hash{hdr.SidecarHash}) {
					missingPQSidecars[hdr.SidecarHash] = struct{}{}
					missingTxs[tx.Hash()] = i
				}
				continue
			}
		}
		if tx.Type() != types.BlobTxType {
			continue
		}

		// Blob transactions require separate blob verification, hence send
		// it to dBFT iff blob is available and verified. Treat missing/empty
		// blob transactions as missing until the node is able to fetch and
		// verify the blob.
		if c.pendingCache != nil {
			missing := false
			for _, h := range tx.BlobHashes() {
				if !c.pendingCache.HasBlobs([]common.Hash{h}) {
					missingBlobs[h] = struct{}{}
					missing = true
				}
			}
			if missing {
				missingTxs[tx.Hash()] = i
			}
		}
	}
	req.missingBlobs = missingBlobs
	req.missingPQSidecars = missingPQSidecars
	req.missingTxs = missingTxs
}

// verifyPreBlockCb is a dbft library setting callback.
func (c *DBFT) verifyPreBlockCb(b dbft.PreBlock[common.Hash, *types.Transaction]) bool {
	dbftBlock := b.(*PreBlock)
	parent := c.chain.CurrentBlock()
	if parent.Number.Cmp(dbftBlock.header.Number) >= 0 {
		log.Warn("proposed PreBlock has already outdated",
			"current block number", parent.Number.Uint64(),
			"proposed block number", dbftBlock.header.Number)
		return false
	}
	if isInvalidTimestamp(c.chain.Config(), dbftBlock.header, c.lastTimestamp) {
		log.Warn("proposed PreBlock has small timestamp",
			"ts", dbftBlock.header.Time,
			"last", c.lastTimestamp)
		return false
	}
	if dbftBlock.missingPQSidecar {
		log.Warn("proposed PreBlock is missing required current-epoch PQ sidecar",
			"number", dbftBlock.header.Number)
		return false
	}
	ethBlock := dbftBlock.ToEthBlock()

	// Only take legacy pool transactions.
	legacyTxs := make(types.Transactions, 0, len(dbftBlock.transactions))
	for _, tx := range dbftBlock.transactions {
		if tx.Type() != types.BlobTxType {
			legacyTxs = append(legacyTxs, tx)
		}
	}
	errs := c.staticPool.Add(legacyTxs, false)
	c.staticPool.ResetStatic()
	for i, err := range errs {
		if err != nil {
			log.Warn("proposed PreBlock has invalid transaction",
				"hash", legacyTxs[i].Hash(),
				"error", err,
			)
			return false
		}
	}

	state, result, err := c.chain.VerifyBlock(ethBlock, true)
	if err != nil {
		log.Warn("proposed PreBlock verification failed",
			"err", err.Error())
		return false
	}

	// Cache processing result for further usage in case if there's no envelopes
	// in the block or fallback signing scheme is used.
	dbftBlock.finalState = state
	dbftBlock.finalReceipts = result.Receipts
	dbftBlock.finalGASUsed = result.GasUsed
	dbftBlock.finalBal, _ = result.EncodedAccessList()

	return true
}

// verifyBlockCb is a dbft library setting callback.
func (c *DBFT) verifyBlockCb(b dbft.Block[common.Hash, *types.Transaction]) bool {
	if !c.chain.Config().IsNeoXAMEV(big.NewInt(int64(c.dbft.Context.BlockIndex))) {
		dbftBlock := b.(*Block)
		parent := c.chain.CurrentBlock()
		if parent.Number.Cmp(dbftBlock.header.Number) >= 0 {
			log.Warn("proposed block has already outdated",
				"current block number", parent.Number.Uint64(),
				"proposed block number", dbftBlock.header.Number)
			return false
		}
		if isInvalidTimestamp(c.chain.Config(), dbftBlock.header, c.lastTimestamp) {
			log.Warn("proposed block has small timestamp",
				"ts", dbftBlock.header.Time,
				"last", c.lastTimestamp)
			return false
		}

		ethBlock := types.NewBlockWithHeader(dbftBlock.header).WithBody(types.Body{Transactions: dbftBlock.transactions, Uncles: nil, Withdrawals: dbftBlock.withdrawals})
		state, result, err := c.chain.VerifyBlock(ethBlock, true)
		if err != nil {
			log.Warn("proposed block verification failed",
				"err", err.Error())
			return false
		}

		// Verify NextConsensus based on the state got after in-block transactions processing.
		var expected common.Hash
		multisig, threshold := c.getNextConsensus(dbftBlock.header, state)
		if c.chain.Config().IsNeoXAMEV(new(big.Int).Add(dbftBlock.header.Number, bigOne)) {
			expected = threshold
		} else {
			expected = multisig
		}
		if dbftBlock.header.MixDigest != expected {
			log.Warn("Invalid NextConsensus in the proposed block",
				"expected", expected.String(),
				"actual", dbftBlock.header.MixDigest.String())
			return false
		}

		dbftBlock.state = state
		dbftBlock.receipts = result.Receipts
		dbftBlock.accessList, _ = result.EncodedAccessList()

		return true
	}

	log.Crit("unexpected call to VerifyBlock")

	return false
}

// broadcastCb is a dbft library setting callback.
func (c *DBFT) broadcastCb(p dbft.ConsensusPayload[common.Hash, *types.Transaction]) {
	if err := p.(*Payload).Sign(c.dbft.Priv.(*Signer)); err != nil {
		log.Warn("can't sign consensus payload", "error", err)
	}

	ep := &p.(*Payload).Message
	err := c.broadcast(ep)
	if err != nil {
		log.Warn("can't broadcast consensus message", "error", err)
	}
}

// newPreCommitCb is a dbft library setting callback.
func (c *DBFT) newPreCommitCb(data []byte) dbft.PreCommit {
	return &preCommit{dataExt: data}
}

// newPreBlockFromContextCb is a dbft library setting callback.
func (c *DBFT) newPreBlockFromContextCb(ctx *dbft.Context[common.Hash, *types.Transaction]) dbft.PreBlock[common.Hash, *types.Transaction] {
	prepareReq := ctx.PreparationPayloads[ctx.PrimaryIndex]
	if prepareReq == nil {
		panic("can't create new PreBlock from context: prepare request is nil")
	}

	return c.newPreBlockFromContext(prepareReq.GetPrepareRequest().(*prepareRequest).SealingProposal)
}

// processPreBlockCb is a dbft library setting callback.
func (c *DBFT) processPreBlockCb(b dbft.PreBlock[common.Hash, *types.Transaction]) error {
	var (
		ctx = c.dbft.Context
		pre = b.(*PreBlock)
	)
	// A short path: there's no envelopes at all, use proposed transactions as-is.
	envCount := pre.envelopeCount()
	if envCount == 0 {
		pre.finalTransactions = pre.transactions
		pre.confirmedPQSidecarHashes = collectPQSidecarHashes(pre.finalTransactions)
	} else {
		var decryptedTxsBytes [][]byte
		if pre.isPQ {
			var err error
			decryptedTxsBytes, err = c.pqDecryptPreBlock(pre, &ctx)
			if err != nil {
				return err
			}
		} else {
			var (
				encryptedKeysCurr = make([]*tpke.CipherText, 0, len(pre.envelopesV1))
				encryptedKeysPrev []*tpke.CipherText
				encryptedMsgsCurr = make([][]byte, 0, len(pre.envelopesV1))
				encryptedMsgsPrev [][]byte
				currSharesCnt     int
				prevSharesCnt     int
			)
			for _, d := range pre.envelopesV1 {
				if d.dkgRound == pre.dkgRound {
					encryptedKeysCurr = append(encryptedKeysCurr, d.encryptedKey)
					encryptedMsgsCurr = append(encryptedMsgsCurr, d.encryptedMsg)
					currSharesCnt++
				} else {
					encryptedKeysPrev = append(encryptedKeysPrev, d.encryptedKey)
					encryptedMsgsPrev = append(encryptedMsgsPrev, d.encryptedMsg)
					prevSharesCnt++
				}
			}

			var (
				sharesCurr = make(map[int][]*tpke.DecryptionShare, ctx.M())
				sharesPrev = make(map[int][]*tpke.DecryptionShare)
				blockNum   = pre.header.Number.Uint64() - 1
			)
			for _, preC := range ctx.PreCommitPayloads {
				if preC != nil && preC.ViewNumber() == ctx.ViewNumber {
					dkgIndex, err := c.backend.GetDKGIndex(blockNum, int(preC.ValidatorIndex()))
					if err != nil {
						return fmt.Errorf("get DKG index failed: ValidatorIndex %d, block height %d", int(preC.ValidatorIndex()), blockNum)
					}
					curr, prev := preC.GetPreCommit().(*preCommit).SharesV1()
					if len(curr) == currSharesCnt {
						// Indexes in shares map must use DKG index.
						sharesCurr[dkgIndex] = curr
					} else {
						log.Error("number of shares for the current round mismatch",
							"round", pre.dkgRound,
							"validator", preC.ValidatorIndex(),
							"validator DKG index", dkgIndex,
							"expected", currSharesCnt,
							"actual", len(curr))
					}
					if len(prev) == prevSharesCnt {
						// Indexes in shares map must use DKG index.
						sharesPrev[dkgIndex] = prev
					} else {
						log.Error("number of shares for the previous round mismatch",
							"round", pre.dkgRound-1,
							"validator", preC.ValidatorIndex(),
							"validator DKG index", dkgIndex,
							"expected", prevSharesCnt,
							"actual", len(prev))
					}
				}
			}

			c.lock.RLock()
			ks := c.amevKeystore
			c.lock.RUnlock()
			if ks == nil {
				return errors.New("anti-MEV keystore is not initialized")
			}
			var err error
			if len(encryptedKeysCurr) > 0 {
				decryptedTxsBytes, err = ks.AggregateAndDecryptWithShare(encryptedKeysCurr, encryptedMsgsCurr, sharesCurr)
				if err != nil {
					// Some shares are invalid, valid shares isn't enough to decrypt, wait for more shares to be collected.
					return fmt.Errorf("failed to decrypt Encrypted transactions for the current DKG round %d, not enough valid shares: %w", pre.dkgRound, err)
				}
			}
			var decryptedTxsBytesPrev [][]byte
			if pre.dkgRound >= crossEpochDecryptionStartRound && len(encryptedKeysPrev) > 0 {
				decryptedTxsBytesPrev, err = ks.AggregateAndDecryptWithReshare(encryptedKeysPrev, encryptedMsgsPrev, sharesPrev)
				if err != nil {
					// Some shares are invalid, valid shares isn't enough to decrypt, wait for more shares to be collected.
					return fmt.Errorf("failed to decrypt Encrypted transactions for the previous DKG round %d, not enough valid shares: %w", pre.dkgRound-1, err)
				}
			}

			// Merge two slices of decrypted transactions into a single slice preserving original Envelopes order.
			if len(decryptedTxsBytes)+len(decryptedTxsBytesPrev) != len(pre.envelopesV1) {
				// Some shares are invalid, valid shares isn't enough to decrypt, wait for more shares to be collected.
				return fmt.Errorf("invalid number of Decrypted transactions: expected %d, actual %d", len(pre.envelopesV1), len(decryptedTxsBytes)+len(decryptedTxsBytesPrev))
			}
			var prevI int
			for i, d := range pre.envelopesV1 {
				if d.dkgRound != pre.dkgRound {
					decryptedTxsBytes = slices.Insert(decryptedTxsBytes, i, decryptedTxsBytesPrev[prevI])
					prevI++
				}
			}
		}

		// Now validate decrypted transactions and construct final list of transactions for the block.
		parent := c.chain.GetHeader(pre.header.ParentHash, pre.header.Number.Uint64()-1)
		if parent == nil {
			return fmt.Errorf("missing parent header %s at height %d", pre.header.ParentHash, pre.header.Number.Uint64()-1)
		}
		state, err := c.chain.StateAt(parent.Root, parent.Number, parent.Time)
		if err != nil {
			return fmt.Errorf("failed to get parent state: %w", err)
		}
		// Initialize EVM context for transaction validation and reconstruct the block like a miner.
		var (
			receipts []*types.Receipt
			allLogs  []*types.Log
			evm      = vm.NewEVM(core.NewEVMBlockContext(pre.header, c.chain, &pre.header.Coinbase), state, c.chain.Config(), vm.Config{})
			gasPool  = core.NewGasPool(pre.header.GasLimit)

			blockAccessList = bal.NewConstructionBlockAccessList()
		)
		// Run the pre-execution system calls
		bal, err := core.PreExecution(context.Background(), pre.header.ParentBeaconRoot, parent, c.chain.Config(), evm, pre.header.Number, pre.header.Time)
		if err != nil {
			return err
		}
		blockAccessList.Merge(bal)

		var (
			j                    int
			txx                  = make([]*types.Transaction, 0)
			blobGasUsed          uint64
			confirmedPQSidecars  []common.Hash
			envelopes            = make([]*antimev.EnvelopeInfo, 0, envCount)
			signer               = types.MakeSigner(c.chain.Config(), pre.header.Number, pre.header.Time)
			skipAccounts         = make(map[common.Address]bool) // Record accounts have failed transactions in reconstruction.
			fallbackToPreBlockTx = func(i int, isEnvelope bool, sender common.Address, decrypted *types.Transaction, err error) {
				// Log the fallback event.
				if isEnvelope {
					if err == nil {
						panic("bug: no error is given to fallback an Envelope")
					}
					errStr := err.Error()
					envelopes = append(envelopes, &antimev.EnvelopeInfo{
						Envelope:  pre.transactions[i],
						Decrypted: decrypted,
						Err:       &errStr,
					})
					j++
				}
				// Use original Envelope or non-envelope transaction as-is.
				// Legacy staticPool does not accept EIP-4844 blob transactions,
				// matching verifyPreBlockCb.
				tx := pre.transactions[i]
				allowed := tx.Type() == types.BlobTxType
				if !allowed {
					errs := c.staticPool.Add([]*types.Transaction{tx}, false)
					allowed = errs[0] == nil
				}
				if allowed {
					var (
						snap = state.Snapshot()
						gp   = gasPool.Snapshot()
					)
					txIdx := len(txx)
					state.SetTxContext(tx.Hash(), txIdx, uint32(txIdx+1))
					receipt, bal, err := core.ApplyTransaction(context.Background(), evm, gasPool, state, pre.header, tx)
					if err != nil {
						state.RevertToSnapshot(snap)
						gasPool.Set(gp)
						// Drop following transactions from this account.
						skipAccounts[sender] = true
					} else {
						txx = append(txx, tx)
						receipts = append(receipts, receipt)
						allLogs = append(allLogs, receipt.Logs...)
						blockAccessList.Merge(bal)
						if tx.Type() == types.BlobTxType {
							blobGasUsed += tx.BlobGas()
						}
						if hdr, err := antimev.DecodeEnvelopeV2(tx); err == nil {
							confirmedPQSidecars = append(confirmedPQSidecars, hdr.SidecarHash)
						}
					}
				} else {
					// Drop following transactions from this account.
					skipAccounts[sender] = true
				}
			}
		)

		// If we're backup, then pre.finalReceipts are filled in during PreBlock verification;
		// if we're primary, then reuse receipts got after PrepareRequest construction since
		// PreBlock verification code is not executed by block proposer.
		preReceipts := pre.finalReceipts
		if ctx.IsPrimary() && pre.finalState == nil && c.sealingBlock != nil && c.sealingBlock.NumberU64() == pre.header.Number.Uint64() {
			preReceipts = c.sealingReceipts
		}
		if len(preReceipts) != len(pre.transactions) {
			return fmt.Errorf("number of receipts mismatch: expected %d, actual %d", len(pre.transactions), len(preReceipts))
		}
		// No need to reinitialize static pool since it was already initialized in verifyPreBlockCb.
		// Always reset the static pool on return, including error paths.
		defer c.staticPool.ResetStatic()
		for i := range pre.transactions {
			isEnvelope := j < envCount && pre.envelopeTxIndex(j) == i
			sender, err := types.Sender(signer, pre.transactions[i])
			if err != nil || skipAccounts[sender] {
				if isEnvelope {
					j++
				}
				continue
			}
			if !isEnvelope || // pre.transactions[i] is not an envelope, use it as-is.
				decryptedTxsBytes[j] == nil { // pre.transactions[i] is Envelope, but its content failed to be decrypted, use Envelope as-is.
				if isEnvelope {
					fallbackToPreBlockTx(i, true, sender, nil, errEnvelopeDecryption)
				} else {
					fallbackToPreBlockTx(i, false, sender, nil, nil)
				}
				continue
			}
			log.Info("Envelope data decrypted",
				"envelope hash", pre.transactions[i].Hash(),
				"envelope index", i,
				"data", hex.EncodeToString(decryptedTxsBytes[j]))
			var decryptedTx = new(types.Transaction)
			if err := decryptedTx.UnmarshalBinary(decryptedTxsBytes[j]); err != nil {
				fallbackToPreBlockTx(i, true, sender, nil, errDecryptedDecoding)
				continue
			}
			if err = c.validateDecryptedTx(pre.header, decryptedTx, pre.transactions[i], preReceipts[i]); err != nil {
				fallbackToPreBlockTx(i, true, sender, decryptedTx, err)
				continue
			}
			if errs := c.staticPool.Add([]*types.Transaction{decryptedTx}, false); errs[0] != nil {
				fallbackToPreBlockTx(i, true, sender, decryptedTx, errDecryptedRejectedByPool)
				continue
			}
			var (
				snap = state.Snapshot()
				gp   = gasPool.Snapshot()
			)
			txIdx := len(txx)
			state.SetTxContext(decryptedTx.Hash(), txIdx, uint32(txIdx+1))
			receipt, bal, err := core.ApplyTransaction(context.Background(), evm, gasPool, state, pre.header, decryptedTx)
			if err != nil {
				state.RevertToSnapshot(snap)
				gasPool.Set(gp)
				c.staticPool.RemoveStatic(decryptedTx.Hash())
				fallbackToPreBlockTx(i, true, sender, decryptedTx, errDecryptedRejectedByEVM)
				continue
			} else {
				envelopes = append(envelopes, &antimev.EnvelopeInfo{
					Envelope:  pre.transactions[i],
					Decrypted: decryptedTx,
					Err:       nil,
				})
				if hdr, err := antimev.DecodeEnvelopeV2(pre.transactions[i]); err == nil {
					confirmedPQSidecars = append(confirmedPQSidecars, hdr.SidecarHash)
				}
				txx = append(txx, decryptedTx)
				receipts = append(receipts, receipt)
				allLogs = append(allLogs, receipt.Logs...)
				blockAccessList.Merge(bal)
				j++
			}
		}
		requests, bal, err := core.PostExecution(context.Background(), c.chain.Config(), pre.header.Number, pre.header.Time, allLogs, pre.withdrawals, evm, uint32(len(txx)+1))
		if err != nil {
			return err
		}
		blockAccessList.Merge(bal)
		if requests != nil {
			reqHash := types.CalcRequestsHash(requests)
			pre.header.RequestsHash = &reqHash
		}
		if pre.header.BlobGasUsed != nil {
			blobGas := blobGasUsed
			pre.header.BlobGasUsed = &blobGas
		}
		// Finalize the block, applying any consensus engine specific extras (e.g. block rewards)
		c.Finalize(c.chain, pre.header, state, &types.Body{Transactions: txx, Withdrawals: pre.withdrawals})

		pre.finalTransactions = txx
		pre.finalState = state
		pre.finalReceipts = receipts
		pre.finalGASUsed = gasPool.Used()
		pre.finalBal = blockAccessList.ToEncodingObj()
		pre.confirmedPQSidecarHashes = confirmedPQSidecars
		if len(envelopes) > 0 {
			c.envelopeFeed.Send(envelopes)
		}
	}
	return nil
}

// newStaticPool returns an initialized instance of LegacyPool with default config
// except that locals are prohibited and journal is not stored.
func newStaticPool(chain ChainHeaderReader) *legacypool.LegacyPool {
	return legacypool.NewStatic(legacypool.Config{
		Locals:                  nil,
		NoLocals:                true,
		Journal:                 "",
		Rejournal:               legacypool.DefaultConfig.Rejournal,
		PriceLimit:              legacypool.DefaultConfig.PriceLimit,
		PriceBump:               legacypool.DefaultConfig.PriceBump,
		AccountSlots:            legacypool.DefaultConfig.AccountSlots,
		GlobalSlots:             legacypool.DefaultConfig.GlobalSlots,
		AccountQueue:            legacypool.DefaultConfig.AccountQueue,
		GlobalQueue:             legacypool.DefaultConfig.GlobalQueue,
		Lifetime:                legacypool.DefaultConfig.Lifetime,
		ReannounceTimeThreshold: legacypool.DefaultConfig.ReannounceTimeThreshold,
		ReannounceRemotes:       false,
	}, chain)
}

// initStaticPool initializes the static pool with the provided parent header.
func (c *DBFT) initStaticPool(parent *types.Header, state *state.StateDB) error {
	return c.staticPool.InitStatic(legacypool.DefaultConfig.PriceLimit, parent, state, &txpool.EmptyReservationHandle{}, false)
}

// validateDecryptedTx checks the validity of the transaction to determine whether the outer envelope transaction should be replaced.
func (c *DBFT) validateDecryptedTx(head *types.Header, decryptedTx *types.Transaction, envelope *types.Transaction, envelopeReceipt *types.Receipt) error {
	// Make sure the transaction type is supported by legacy tx pool
	if decryptedTx.Type() == types.BlobTxType {
		return errDecryptedTypeUnsupported
	}

	// Make sure the transaction is signed properly and has the same sender and nonce with envelope
	if decryptedTx.Nonce() != envelope.Nonce() {
		return errDecryptedNonceMismatch
	}

	// Ensure the gasprice covers the block's baseFee and is high enough to replace the envelope transaction.
	if head.BaseFee != nil {
		if decryptedTx.GasFeeCapIntCmp(head.BaseFee) < 0 {
			return errDecryptedUnderpriced
		}
		baseFee := uint256.MustFromBig(head.BaseFee)
		if decryptedTx.EffectiveGasTipCmp(envelope, baseFee) < 0 {
			return errDecryptedUnderpriced
		}
	} else if decryptedTx.EffectiveGasTipCmp(envelope, nil) < 0 {
		return errDecryptedUnderpriced
	}

	// Ensure envelope sender matches decrypted sender.
	envelopeFrom, err := types.Sender(c.signerConfig, envelope)
	if err != nil {
		return txpool.ErrInvalidSender
	}
	decryptedFrom, err := types.Sender(c.signerConfig, decryptedTx)
	if err != nil {
		return txpool.ErrInvalidSender
	}
	if envelopeFrom != decryptedFrom {
		return errDecryptedSenderMismatch
	}

	// Ensure decrypted hash matches the one specified in an unencrypted part of Envelope data.
	expectedH := antimev.GetEncryptedHash(envelope)
	if decryptedTx.Hash().Cmp(expectedH) != 0 {
		return errDecryptedHashMismatch
	}
	// Ensure decrypted gas limit is the same as the envelope declared
	expectedG := antimev.GetEncryptedGas(envelope.Data())
	if decryptedTx.Gas() != uint64(expectedG) {
		return errDecryptedGasMismatch
	}
	// Ensure decrypted gas limit has been allocated by Envelope
	if decryptedTx.Gas() > envelopeReceipt.GasUsed {
		return errDecryptedGasNotAllocated
	}

	return nil
}

// newPreBlockFromContext is a dBFT callback that builds [PreBlock] from the provided dBFT proposal
// filling all appropriate fields from dBFT context. It doesn't set transactions or any
// other information except the header itself.
func (c *DBFT) newPreBlockFromContext(sealingProposal *types.Header) *PreBlock {
	ctx := c.dbft.Context

	// Avoid changing PrepareRequest itself.
	h := types.CopyHeader(sealingProposal)

	// BlockIndex -> Number
	h.Number = big.NewInt(int64(ctx.BlockIndex))

	// PrimaryIndex -> Nonce
	binary.BigEndian.PutUint64(h.Nonce[:], uint64(ctx.PrimaryIndex))

	h.Difficulty = c.getDifficulty(int(ctx.PrimaryIndex), uint64(ctx.BlockIndex))

	// Do not fill PreBlock's transactions. First of all, transactions are not
	// needed for block signing or block signature verification. Secondly, some
	// transactions may be missing by the moment of call to NewBlockFromContext
	// (dBFT has only the full set of their hashes). Once all transactions are
	// fetched and the commits are collected, SetTransactions callback will be
	// called by dBFT library to properly initialize PreBlock's transactions.
	round := uint32(0)
	if c.dkgSnapshot != nil && c.dkgSnapshot.Round > 0 {
		round = uint32(c.dkgSnapshot.Round - 1)
	}
	isPQ := c.chain != nil && c.chain.Config().IsNeoXPQAMEV(h.Number)
	var (
		parentHeader *types.Header
		parentState  *state.StateDB
	)
	if isPQ {
		parentNum := h.Number.Uint64() - 1
		parentHeader = c.chain.GetHeader(h.ParentHash, parentNum)
		if parentHeader != nil {
			if st, err := c.chain.StateAt(parentHeader.Root, parentHeader.Number, parentHeader.Time); err == nil {
				parentState = st
			}
			if c.backend != nil {
				if onChainRound, err := getRoundNumber(c.backend, parentState, parentHeader); err == nil {
					round = uint32(onChainRound)
					if c.dkgSnapshot != nil && c.dkgSnapshot.Round != onChainRound+1 {
						c.dkgSnapshot.Round = onChainRound + 1
					}
				}
			}
		}
	}
	res := &PreBlock{
		header:                 h,
		dkgRound:               round,
		enforceECDSASignatures: c.config.enforceECDSASignatures || isPQ,
		isPQ:                   isPQ,
	}
	if isPQ {
		if c.pendingCache != nil {
			res.getPQSidecar = c.pendingCache.GetPQSidecar
		}
		res.txSigner = types.MakeSigner(c.chain.Config(), h.Number, h.Time)
		parentNum := h.Number.Uint64() - 1
		if round > 0 {
			res.pqCommitteeCurr = c.getPQCommittee(round, parentState, parentHeader)
		}
		if c.backend != nil {
			res.pqNodeIDByAddr = make(map[common.Address]int, len(ctx.Validators))
			for i, v := range ctx.Validators {
				if pk, ok := v.(*PublicKey); ok {
					if dkgIndex, err := c.backend.GetDKGIndex(parentNum, i); err == nil {
						res.pqNodeIDByAddr[pk.Account] = dkgIndex
						if i == ctx.MyIndex {
							res.pqLocalNodeID = dkgIndex
						}
					} else if i == ctx.MyIndex {
						log.Warn("Failed to resolve local PQ committee node ID", "height", parentNum, "myIndex", ctx.MyIndex, "err", err)
					}
				}
			}
		}
	}
	// Withdrawals are temporary empty if Shanghai is passed.
	if c.chain.Config().IsShanghai(h.Number, h.Time) {
		res.withdrawals = emptyWithdrawals
	}

	return res
}

func (c *DBFT) getBlockWitness(pub *tpke.PublicKey, block *Block) ([]byte, error) {
	dctx := c.dbft.Context

	// Validators sorting order is guaranteed by governance contract, they are sorted
	// by bytes order, thus, no additional sorting here.
	vals := make([]common.Address, len(dctx.Validators))
	for i := range dctx.Validators {
		vals[i] = dctx.Validators[i].(*PublicKey).Account
	}

	res := dbftutil.FlattenAddresses(vals)
	sigs := make(map[common.Address][]byte)
	for i := range vals {
		if p := dctx.CommitPayloads[i]; p != nil && p.ViewNumber() == dctx.ViewNumber {
			sigs[vals[i]] = p.GetCommit().Signature()
		}
	}
	m := c.dbft.Context.M()
	// Signatures sorting order is the same as corresponding *sorted* validators order.
	for i, j := 0, 0; i < len(vals) && j < m; i++ {
		if sig, ok := sigs[vals[i]]; ok {
			res = append(res, sig...)
			j++
		}
	}

	switch v := dbftutil.Extra(block.header.Extra).Version(); v {
	case dbftutil.ExtraV0, dbftutil.ExtraV3:
		return res, nil
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		// Enforce multisignature-based signing scheme for NeoXAMEV-1 height or if enforcing configured.
		cfg := c.chain.Config()
		if c.config.enforceECDSASignatures || (cfg.NeoXAMEVBlock != nil && block.header.Number.Cmp(new(big.Int).Sub(cfg.NeoXAMEVBlock, bigOne)) == 0) {
			return res, nil
		}

		if pub == nil {
			return nil, errors.New("global public key is not provided")
		}
		res = dbftutil.FlattenAddresses([]dbftutil.Encodable{pub})
		shares := make(map[int]*tpke.SignatureShare)
		// Take all available shares since some of them may be invalid.
		for i := 0; i < len(vals); i++ {
			if p := dctx.CommitPayloads[i]; p != nil && p.ViewNumber() == dctx.ViewNumber {
				blockNum := block.header.Number.Uint64() - 1
				dkgIndex, err := c.backend.GetDKGIndex(blockNum, i)
				if err != nil {
					return nil, fmt.Errorf("get DKG index failed: ValidatorIndex %d, block height %d", i, blockNum)
				}
				shares[dkgIndex], err = p.GetCommit().(*commit).share()
				if err != nil {
					// It's a program error since all commits are expected to be verified by this
					// moment and hence, contain proper share.
					log.Crit("failed to get commit share",
						"from", i,
						"error", err)
				}
			}
		}
		msg := dbftRLP(block.header)
		c.lock.RLock()
		ks := c.amevKeystore
		c.lock.RUnlock()
		sig, err := ks.AggregateAndVerifySig(msg, shares, v == dbftutil.ExtraV1)
		if err != nil {
			return nil, fmt.Errorf("failed to aggregate signature: %w", err)
		}
		res = append(res, sig.Bytes()...)

		return res, nil
	default:
		return nil, fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, v)
	}
}

// WithEthAPIBackend initializes Eth API backend and transaction API for
// proper consensus module work.
func (c *DBFT) WithEthAPIBackend(b ethapi.Backend) {
	c.backend = b
	c.txAPI = ethapi.NewTransactionAPI(b, new(ethapi.AddrLocker))
}

// WithLogLevel updates dBFT logger log level to the provided one if specified.
func (c *DBFT) WithLogLevel(logLevel string) error {
	if len(logLevel) == 0 {
		return nil
	}

	level, err := zapcore.ParseLevel(logLevel)
	if err != nil {
		return fmt.Errorf("unexpected dBFT log level %s: %w", logLevel, err)
	}
	c.config.logLevel.SetLevel(level)
	return nil
}

// EnforceECDSASignatures enforces ECDSA multisignature block signing scheme.
// This setting will be applied starting from NeoXAMEV fork.
func (c *DBFT) EnforceECDSASignatures() {
	c.config.enforceECDSASignatures = true
}

// WithBroadcast sets callback to notify the caller about new consensus message.
func (c *DBFT) WithBroadcast(f func(m *dbftproto.Message) error) {
	c.broadcast = f
}

// WithRequestBlobs sets callback to request the missing blob tx commitments from neighbor nodes.
func (c *DBFT) WithRequestBlobs(f func(hashed []common.Hash)) {
	c.requestBlobs = f
}

// WithFetchCommitWitness sets the callback used to retrieve a missing ExtraV3
// off-header commit witness for parent block H from BEACON4 peers when a lagging
// validator becomes Primary for H+1.
func (c *DBFT) WithFetchCommitWitness(f func(hash common.Hash, verify func([]byte) bool) []byte) {
	c.fetchCommitWitness = f
}

func (c *DBFT) clearSealingState() {
	c.sealingState = nil
	c.sealingBlock = nil
	c.sealingReceipts = nil
}

// WithBeacon initializes beacon protocol related channels and functions.
func (c *DBFT) WithBeacon(beacon Beacon, syncing SyncingFn) {
	// The channel to broadcast new blocks in beacon protocol.
	c.scope.Track(c.blockFeed.Subscribe(beacon.BlockBroadcaster()))
	// The callback to request a new block proposal for view change.
	c.refreshProposal = beacon.RefreshPendingPayload
	// Defer event feed subscriptions until Start launches eventLoop so
	// non-mining nodes and pre-Start sync retries cannot block feed senders.
	c.beacon = beacon
	c.syncing = syncing
	// The cache reader to check pending payloads and their status.
	c.pendingCache = beacon
}

// WithZKFiles initializes the paths of ZK required files. Each pair of R1CS and PK
// will be used in different cases, e.g. r1cs1 and pk1 for 1 message encryption, r1cs7
// and pk7 for 7 message encryption. Ref https://github.com/bane-labs/zk-dkg.
func (c *DBFT) WithZKFiles(r1cs1, r1cs2, r1cs7, pk1, pk2, pk7 string) error {
	for _, path := range []string{r1cs1, r1cs2, r1cs7, pk1, pk2, pk7} {
		if len(path) > 0 {
			_, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("failed to stat %s: %w", path, err)
			}
		}
	}
	c.lock.Lock()
	c.zkFiles = &zkFiles{
		oneMsgR1CSPath:         r1cs1,
		twoMsgR1CSPath:         r1cs2,
		sevenMsgR1CSPath:       r1cs7,
		oneMsgProvingKeyPath:   pk1,
		twoMsgProvingKeyPath:   pk2,
		sevenMsgProvingKeyPath: pk7,
	}
	c.lock.Unlock()
	return nil
}

// postBlock is a callback that updates latest accepted block data and resets
// last proposal data. It must be called every time new block arrives from chain
// or from consensus.
func (c *DBFT) postBlock(h *types.Header, state *state.StateDB) {
	num := h.Number.Uint64()
	if c.lastIndex < num {
		c.lastTimestamp = h.Time
		c.lastIndex = h.Number.Uint64()
		c.lastBlockHash = h.Hash()
		c.lastBlockSealHash, _ = honestSealHash(h) // no error expected, h is verified.
		c.lastBlockExtra = h.Extra
		c.clearSealingState()
		c.pinActivePQSidecars(nil)
		err := c.initStaticPool(h, state)
		if err != nil {
			log.Crit("failed to initialize static pool",
				"height", c.lastIndex,
				"hash", c.lastBlockHash,
				"error", err)
		}

		// handle DKG / PQ key sync with a copied state so contract calls do not mutate staticPool's state.
		if c.shouldRunDKG(h) {
			c.lock.RLock()
			ks := c.amevKeystore
			c.lock.RUnlock()
			dkgState := state
			if dkgState != nil {
				dkgState = dkgState.Copy()
			}
			err := c.handleDKG(c.dkgSnapshot, ks, h, dkgState, false)
			if err != nil {
				log.Error("handleDKG error", "height", num, "err", err)
			}
		}
	}
}

func (c *DBFT) shouldRunDKG(h *types.Header) bool {
	if h == nil || h.Number == nil {
		return false
	}
	if c.chain != nil && c.chain.Config().IsNeoXPQAMEV(h.Number) {
		return true
	}
	return c.config.dkgEnablingHeight >= 0 && h.Number.Uint64() >= uint64(c.config.dkgEnablingHeight)
}

// Author implements consensus.Engine, returning the Ethereum address recovered
// from the header's Coinbase. Engine API expects Author to be the address to send
// reward for in-block transactions to, and thus, in common case Author differs
// from the Primary node that actually was the block's author.
func (c *DBFT) Author(header *types.Header) (common.Address, error) {
	return header.Coinbase, nil
}

// ecdsaSignersForHeader returns the validator addresses and ECDSA commit
// signatures for header. For ExtraV3 headers, it resolves them from the cached/
// persisted CommitWitness or from child block H+1's LastCommit in the chain.
func (c *DBFT) ecdsaSignersForHeader(header *types.Header) ([]common.Address, [][]byte, error) {
	if dbftutil.IsExtraV3(header.Extra) {
		n := len(c.config.StandByValidators)
		if w := c.GetCommitWitness(header.Hash()); len(w) > 0 {
			return dbftutil.ParseECDSAWitness(w, n)
		}
		if c.chain != nil && header.Number != nil {
			if next := c.chain.GetHeaderByNumber(header.Number.Uint64() + 1); next != nil && next.ParentHash == header.Hash() {
				return dbftutil.Extra(next.Extra).LastCommitSigners(n)
			}
		}
		return nil, nil, fmt.Errorf("commit witness not found for ExtraV3 header %v (%s)", header.Number, header.Hash())
	}
	return dbftutil.Extra(header.Extra).ECDSASigners(len(c.config.StandByValidators))
}

// Primary returns the Ethereum address of block's Primary validator. It's the node
// that was the author of accepted block's proposal. For beneficiary (in-block
// transactions reward receiver) please, refer to Author. This method expects block's
// Extra to be properly filled with at least a set of validators for the corresponding
// consensus round.
func (c *DBFT) Primary(header *types.Header) (common.Address, error) {
	vals, _, err := c.ecdsaSignersForHeader(header)
	if err != nil {
		return common.Address{}, fmt.Errorf("failed to retrieve validators addresses and signatures from header: %w", err)
	}
	idx := int(header.Primary())
	if idx >= len(vals) {
		return common.Address{}, fmt.Errorf("primary index %d out of range for %d validators", idx, len(vals))
	}
	return vals[idx], nil
}

// Signers returns the set of Ethereum consensus node addresses that committed the
// given header. Note that for the block of same height there might be different
// set of signers returned by different nodes depending on the set of block's signatures.
func (c *DBFT) Signers(header *types.Header) ([]common.Address, error) {
	_, sigs, err := c.ecdsaSignersForHeader(header)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve validators addresses and signatures from header: %w", err)
	}
	var (
		signers = make([]common.Address, len(sigs))
		h       = HonestSealHashV0(header).Bytes()
	)
	for i := range sigs {
		pubkey, err := crypto.Ecrecover(h, sigs[i])
		if err != nil {
			return nil, fmt.Errorf("failed to recover signer from signature %d: %w", i, err)
		}
		signers[i] = crypto.PubkeyBytesToAddress(pubkey)
	}
	return signers, nil
}

// Validators returns the set of Ethereum consensus node addresses that are validators
// of the given header. Note that for the block of same height the set of validators is
// always the same.
func (c *DBFT) Validators(header *types.Header) ([]common.Address, error) {
	vals, _, err := c.ecdsaSignersForHeader(header)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve validators addresses and signatures from header: %w", err)
	}
	return vals, nil
}

// VerifyHeader checks whether a header conforms to the consensus rules.
func (c *DBFT) VerifyHeader(chain consensus.ChainHeaderReader, header *types.Header) error {
	return c.verifyHeader(chain, header, nil, true)
}

// VerifyHeaders is similar to VerifyHeader, but verifies a batch of headers. The
// method returns a quit channel to abort the operations and a results channel to
// retrieve the async verifications (the order is that of the input slice).
func (c *DBFT) VerifyHeaders(chain consensus.ChainHeaderReader, headers []*types.Header) (chan<- struct{}, <-chan error) {
	abort := make(chan struct{})
	results := make(chan error, len(headers))

	go func() {
		for i, header := range headers {
			err := c.verifyHeader(chain, header, headers[:i], true)

			select {
			case <-abort:
				return
			case results <- err:
			}
		}
	}()
	return abort, results
}

// verifyHeader checks whether a header conforms to the consensus rules.The
// caller may optionally pass in a batch of parents (ascending order) to avoid
// looking those up from the database. This is useful for concurrently verifying
// a batch of new headers.
func (c *DBFT) verifyHeader(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header, isSealed bool) error {
	if header.Number == nil {
		return errUnknownBlock
	}
	number := header.Number.Uint64()

	// Reject unsealed consensus proposals whose timestamp is too far ahead of the
	// local clock so backups trigger a view change. Sealed blocks are validated
	// deterministically via their 2f+1 consensus seal without local wall-clock bounds.
	if !isSealed && isFutureProposalTimestamp(header.Time, uint64(time.Now().Unix())) {
		return consensus.ErrFutureBlock
	}

	// Nonces contain Primary index, so it's not required for them to be 0x00..0
	// ([nonceAuthVote]) or 0xff..f ([nonceDropVote]), thus, skip Nonce check.
	// It's not bound to checkpoint anymore.

	// Check that the extra-data contains version.
	if len(header.Extra) < dbftutil.ExtraVersionLen {
		return errMissingVanity
	}
	var (
		cfg           = chain.Config()
		isAMEV        = cfg.IsNeoXAMEV(header.Number)
		isEthSig      = cfg.IsNeoXEthSig(header.Number)
		isV1Extra     = isAMEV || cfg.IsNeoXAMEV(new(big.Int).Add(header.Number, bigOne))
		isV2Extra     = isEthSig || cfg.IsNeoXEthSig(new(big.Int).Add(header.Number, bigOne))
		isV3Extra     = cfg.IsNeoXPQAMEV(header.Number)
		expectedExtra = dbftutil.ExtraV0
		extra         = dbftutil.Extra(header.Extra)
	)
	if isV1Extra {
		expectedExtra = dbftutil.ExtraV1
	}
	if isV2Extra {
		expectedExtra = dbftutil.ExtraV2
	}
	if isV3Extra {
		expectedExtra = dbftutil.ExtraV3
	}
	if v := extra.Version(); v != expectedExtra {
		return fmt.Errorf("%w: expected %d, got %d", dbftutil.ErrUnexpectedExtraVersion, expectedExtra, v)
	}

	// Check that extra-data contains hashable part filled.
	var expectedHashableExtraLen = dbftutil.HashableExtraV0Len
	if isV1Extra || isV2Extra || isV3Extra {
		expectedHashableExtraLen = dbftutil.HashableExtraV1Len
	}
	if len(header.Extra) < expectedHashableExtraLen {
		return fmt.Errorf("invalid extra hashable len: expected %d, got %d", expectedHashableExtraLen, len(header.Extra))
	}
	if !isSealed && !isV3Extra && len(header.Extra) != expectedHashableExtraLen {
		return fmt.Errorf("invalid unsealed extra len: expected %d, got %d", expectedHashableExtraLen, len(header.Extra))
	}
	if isV3Extra {
		if ss := extra.SignatureScheme(); ss != dbftutil.ExtraV3ECDSAScheme {
			return fmt.Errorf("%w: expected %d, got %d", dbftutil.ErrUnexpectedBlockSignatureScheme, dbftutil.ExtraV3ECDSAScheme, ss)
		}
	}

	if isSealed {
		var (
			n        = len(c.config.StandByValidators)
			m        = crypto.GetBFTHonestNodeCount(n)
			expected int
		)
		if isV3Extra {
			extraNC := common.BytesToHash(header.Extra[dbftutil.ExtraVersionLen+dbftutil.ExtraV3SignatureSchemeLen : dbftutil.HashableExtraV3Len])
			if header.MixDigest == (common.Hash{}) || extraNC == (common.Hash{}) || header.MixDigest != extraNC {
				return errInvalidMixDigest
			}
			// Exact ExtraV3 length (34B on genesis / transition block, or 34B + LastCommit
			// when parent is ExtraV3) is checked in verifyExtraV3LastCommit once parent is resolved.
			if number == 0 && len(header.Extra) != dbftutil.HashableExtraV3Len {
				return fmt.Errorf("invalid ExtraV3 genesis extra len: expected %d, got %d", dbftutil.HashableExtraV3Len, len(header.Extra))
			}
		} else {
			if isV1Extra || isV2Extra {
				if !isAMEV && extra.SignatureScheme() != dbftutil.ExtraV1ECDSAScheme {
					return fmt.Errorf("%w for block %v: expected %d, got %d", dbftutil.ErrUnexpectedBlockSignatureScheme, header.Number, dbftutil.ExtraV1ECDSAScheme, extra.SignatureScheme())
				}
				switch ss := extra.SignatureScheme(); ss {
				case dbftutil.ExtraV1ECDSAScheme:
					expected = dbftutil.HashableExtraV1Len + m*crypto.SignatureLength + n*common.AddressLength
				case dbftutil.ExtraV1ThresholdScheme:
					expected = dbftutil.HashableExtraV1Len + tpke.PublicKeyLen + tpke.SignatureLen
				default:
					return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedBlockSignatureScheme, ss)
				}
			} else {
				expected = dbftutil.HashableExtraV0Len + m*crypto.SignatureLength + n*common.AddressLength
			}
			if len(header.Extra) != expected {
				return fmt.Errorf("invalid extra len: expected %d, got %d: %v", expected, len(header.Extra), header.Extra)
			}

			// Ensure that the mix digest is not zero.
			if !isV1Extra && !isV2Extra && header.MixDigest == (common.Hash{}) {
				return errInvalidMixDigest
			}
		}
	}
	// Ensure that the block doesn't contain any uncles which are meaningless in PoA
	if header.UncleHash != uncleHash {
		return errInvalidUncleHash
	}
	// Ensure that the block's difficulty is meaningful (may not be correct at this point)
	if number > 0 && isSealed {
		if header.Difficulty == nil || (header.Difficulty.Cmp(diffInTurn) != 0 && header.Difficulty.Cmp(diffNoTurn) != 0) {
			return errInvalidDifficulty
		}
	}
	// Verify that the gas limit is <= 2^63-1
	if header.GasLimit > params.MaxGasLimit {
		return fmt.Errorf("invalid gasLimit: have %v, max %v", header.GasLimit, params.MaxGasLimit)
	}
	// Verify existence / non-existence of withdrawalsHash.
	shanghai := chain.Config().IsShanghai(header.Number, header.Time)
	if shanghai && header.WithdrawalsHash == nil {
		return errors.New("missing withdrawalsHash")
	}
	if shanghai && header.WithdrawalsHash.Cmp(types.EmptyWithdrawalsHash) != 0 {
		return fmt.Errorf("invalid withdrawalsHash: have %x, expected %x", header.WithdrawalsHash, &types.EmptyWithdrawalsHash)
	}
	if !shanghai && header.WithdrawalsHash != nil {
		return fmt.Errorf("invalid withdrawalsHash: have %x, expected nil", header.WithdrawalsHash)
	}
	// Verify existence / non-existence of parentBeaconRoot.
	cancun := chain.Config().IsCancun(header.Number, header.Time)
	if cancun && header.ParentBeaconRoot == nil {
		return errors.New("missing parentBeaconRoot")
	}
	if !cancun && header.ParentBeaconRoot != nil {
		return fmt.Errorf("invalid parentBeaconRoot, have %x, expected nil", header.ParentBeaconRoot)
	}
	// Verify existence / non-existence of requestsHash.
	prague := chain.Config().IsPrague(header.Number, header.Time)
	if prague && header.RequestsHash == nil {
		return errors.New("missing requestsHash")
	}
	if !prague && header.RequestsHash != nil {
		return fmt.Errorf("invalid requestsHash, have %x, expected nil", header.RequestsHash)
	}
	// Verify the existence / non-existence of Amsterdam-specific header fields
	amsterdam := chain.Config().IsAmsterdam(header.Number, header.Time)
	if amsterdam && header.BlockAccessListHash == nil {
		return errors.New("missing blockAccessListHash")
	}
	if !amsterdam && header.BlockAccessListHash != nil {
		return fmt.Errorf("invalid blockAccessListHash: have %x, expected nil", *header.BlockAccessListHash)
	}
	if amsterdam && header.SlotNumber == nil {
		return errors.New("missing slotNumber")
	}
	if amsterdam && *header.SlotNumber != 0 {
		return fmt.Errorf("invalid slotNumber: have %x, expected 0", *header.SlotNumber)
	}
	if !amsterdam && header.SlotNumber != nil {
		return fmt.Errorf("invalid slotNumber: have %d, expected nil", *header.SlotNumber)
	}
	// Parent beacon root value check.
	if amsterdam && cancun && header.ParentBeaconRoot.Cmp(common.Hash{}) != 0 {
		return fmt.Errorf("invalid parentBeaconRoot: have %x, expected %x", *header.ParentBeaconRoot, common.Hash{})
	}
	if !amsterdam && cancun && header.ParentBeaconRoot.Cmp(types.EmptyRootHash) != 0 {
		return fmt.Errorf("invalid parentBeaconRoot: have %x, expected %x", *header.ParentBeaconRoot, &types.EmptyRootHash)
	}
	// All basic checks passed, verify cascading fields
	return c.verifyCascadingFields(chain, header, parents, isSealed)
}

// verifyCascadingFields verifies all the header fields that are not standalone,
// rather depend on a batch of previous headers. The caller may optionally pass
// in a batch of parents (ascending order) to avoid looking those up from the
// database. This is useful for concurrently verifying a batch of new headers.
func (c *DBFT) verifyCascadingFields(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header, isSealed bool) error {
	// The genesis block is the always valid dead-end
	number := header.Number.Uint64()
	if number == 0 {
		return nil
	}
	// Ensure that the block's timestamp isn't too close to its parent
	var parent *types.Header
	if len(parents) > 0 {
		parent = parents[len(parents)-1]
	} else {
		parent = chain.GetHeader(header.ParentHash, number-1)
	}
	if parent == nil || parent.Number.Uint64() != number-1 || (isSealed && parent.Hash() != header.ParentHash) {
		return consensus.ErrUnknownAncestor
	}
	if isInvalidTimestamp(chain.Config(), header, parent.Time) {
		return errInvalidTimestamp
	}
	// Verify that the gasUsed is <= gasLimit
	if header.GasUsed > header.GasLimit {
		return fmt.Errorf("invalid gasUsed: have %d, gasLimit %d", header.GasUsed, header.GasLimit)
	}
	if !chain.Config().IsLondon(header.Number) {
		// Verify BaseFee not present before EIP-1559 fork.
		if header.BaseFee != nil {
			return fmt.Errorf("invalid baseFee before fork: have %d, want <nil>", header.BaseFee)
		}
		if err := misc.VerifyGaslimit(parent.GasLimit, header.GasLimit); err != nil {
			return err
		}
	} else if err := eip1559.VerifyEIP1559Header(chain.Config(), parent, header); err != nil {
		// Verify the header's EIP-1559 attributes.
		return err
	}
	if !chain.Config().IsCancun(header.Number, header.Time) {
		switch {
		case header.ExcessBlobGas != nil:
			return fmt.Errorf("invalid excessBlobGas: have %d, expected nil", header.ExcessBlobGas)
		case header.BlobGasUsed != nil:
			return fmt.Errorf("invalid blobGasUsed: have %d, expected nil", header.BlobGasUsed)
		case header.ParentBeaconRoot != nil:
			return fmt.Errorf("invalid parentBeaconRoot, have %#x, expected nil", header.ParentBeaconRoot)
		}
	} else if err := eip4844.VerifyEIP4844Header(chain.Config(), parent, header); err != nil {
		// Verify cancun-specific header fields
		return err
	}
	// This check forces Coinbase to be the same among all consensus nodes.
	if header.Coinbase != c.config.Coinbase {
		return fmt.Errorf("invalid Coinbase: expected %s, got %s", c.config.Coinbase, header.Coinbase)
	}

	// All basic checks passed, verify the seal and return.
	if !isSealed {
		return nil
	}
	return c.verifySeal(chain, header, parents, parent)
}

// isInvalidTimestamp reports whether header.Time violates the minimum ordering
// against parentTime under cfg (strictly greater from Amsterdam onward).
func isInvalidTimestamp(cfg *params.ChainConfig, header *types.Header, parentTime uint64) bool {
	return header.Time < parentTime || (cfg.IsAmsterdam(header.Number, header.Time) && header.Time == parentTime)
}

// isFutureProposalTimestamp reports whether an unsealed proposal's timestamp
// exceeds now by more than allowedFutureProposalTimeSeconds.
func isFutureProposalTimestamp(headerTime, now uint64) bool {
	return headerTime > now+allowedFutureProposalTimeSeconds
}

// VerifyUncles implements consensus.Engine, always returning an error for any
// uncles as this consensus mechanism doesn't permit uncles.
func (c *DBFT) VerifyUncles(chain consensus.ChainReader, block *types.Block) error {
	if len(block.Uncles()) > 0 {
		return errors.New("uncles not allowed")
	}
	return nil
}

// verifySeal checks whether the signature contained in the header satisfies the
// consensus protocol requirements. The method accepts an optional list of parent
// headers that aren't yet part of the local blockchain to generate the snapshots
// from.
func (c *DBFT) verifySeal(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header, parent *types.Header) error {
	// Verifying the genesis block is not supported
	number := header.Number.Uint64()
	if number == 0 {
		return errUnknownBlock
	}

	extra := dbftutil.Extra(header.Extra)
	v, err := extra.ParseVersion()
	if err != nil {
		return fmt.Errorf("invalid extra: %w", err)
	}
	if v == dbftutil.ExtraV3 {
		if err := c.verifyExtraV3LastCommit(chain, header, parents, parent); err != nil {
			return fmt.Errorf("invalid extra: %w", err)
		}
	} else {
		sealHash, err := honestSealHash(header)
		if err != nil {
			return fmt.Errorf("failed to calculate hash: %w", err)
		}
		err = c.verifyExtra(sealHash, header.Extra, parent.NextConsensus(), parent.Extra)
		if err != nil {
			return fmt.Errorf("invalid extra: %w", err)
		}
	}

	// Ensure that the difficulty corresponds to the turn-ness of the signer
	if !c.fakeDiff {
		inturn := c.inturn(header.Primary(), header.Number.Uint64())
		if inturn && header.Difficulty.Cmp(diffInTurn) != 0 {
			return errWrongDifficulty
		}
		if !inturn && header.Difficulty.Cmp(diffNoTurn) != 0 {
			return errWrongDifficulty
		}
	}
	return nil
}

func (c *DBFT) commitWitnessCache() *lru.Cache[common.Hash, []byte] {
	c.commitWitnessOnce.Do(func() {
		if c.commitWitnesses == nil {
			c.commitWitnesses = lru.NewCache[common.Hash, []byte](commitWitnessCacheSize)
		}
	})
	return c.commitWitnesses
}

// SaveCommitWitness caches an ExtraV3 block's off-header Commit witness in a
// bounded LRU cache and persists it to the chain database so the node can embed
// it as LastCommit in block H+1 even across restarts.
func (c *DBFT) SaveCommitWitness(hash common.Hash, witness []byte) {
	if len(witness) == 0 {
		return
	}
	cp := slices.Clone(witness)
	c.commitWitnessCache().Add(hash, cp)
	if c.db != nil {
		rawdb.WriteCommitWitness(c.db, hash, cp)
	}
}

// GetCommitWitness returns the cached or persisted off-header ExtraV3 Commit witness
// for hash, or nil if unavailable. Cold disk hits are returned directly without
// writing back into the hot LRU cache so remote GetCommitWitness queries cannot
// grow memory or evict recent tip witnesses.
func (c *DBFT) GetCommitWitness(hash common.Hash) []byte {
	if w, ok := c.commitWitnessCache().Get(hash); ok && len(w) > 0 {
		return slices.Clone(w)
	}
	if c.db != nil {
		if persisted := rawdb.ReadCommitWitness(c.db, hash); len(persisted) > 0 {
			return persisted
		}
	}
	return nil
}

// FetchCommitWitness returns the ExtraV3 CommitWitness for header from local
// cache/DB, falling back to querying BEACON4 peers and verifying the returned
// witness before persisting it.
func (c *DBFT) FetchCommitWitness(header *types.Header) []byte {
	return c.fetchParentCommitWitness(header)
}

// fetchParentCommitWitness returns the ExtraV3 CommitWitness for parent from
// local cache/DB, falling back to querying BEACON4 peers and verifying the
// returned witness before persisting it.
func (c *DBFT) fetchParentCommitWitness(parent *types.Header) []byte {
	if parent == nil {
		return nil
	}
	hash := parent.Hash()
	if w := c.GetCommitWitness(hash); len(w) > 0 {
		return w
	}
	if c.fetchCommitWitness == nil || c.chain == nil {
		return nil
	}
	w := c.fetchCommitWitness(hash, func(candidate []byte) bool {
		return c.VerifyCommitWitness(c.chain, parent, candidate) == nil
	})
	if len(w) > 0 && c.VerifyCommitWitness(c.chain, parent, w) == nil {
		c.SaveCommitWitness(hash, w)
		return w
	}
	return nil
}

// expectedECDSANextConsensus extracts the expected ECDSA validator-set NextConsensus
// hash committed by a parent header of any Extra version.
func expectedECDSANextConsensus(parentNextConsensus common.Hash, parentExtra dbftutil.Extra) (common.Hash, error) {
	pv, err := parentExtra.ParseVersion()
	if err != nil {
		return common.Hash{}, fmt.Errorf("parent: %w", err)
	}
	switch pv {
	case dbftutil.ExtraV0:
		return parentNextConsensus, nil
	case dbftutil.ExtraV1, dbftutil.ExtraV2, dbftutil.ExtraV3:
		var offset = dbftutil.ExtraVersionLen + dbftutil.ExtraV1SignatureSchemeLen
		return common.BytesToHash(parentExtra[offset : offset+common.HashLength]), nil
	default:
		return common.Hash{}, fmt.Errorf("%w of parent block: %d", dbftutil.ErrUnexpectedExtraVersion, pv)
	}
}

// verifyECDSACommitWitness verifies that witness is a valid t-of-n ECDSA BFT
// signature set over target signed by the validator set committed by ancestor.
func (c *DBFT) verifyECDSACommitWitness(target, ancestor *types.Header, witness []byte) error {
	vals, sigs, err := dbftutil.ParseECDSAWitness(witness, len(c.config.StandByValidators))
	if err != nil {
		return fmt.Errorf("failed to parse commit witness: %w", err)
	}
	expected, err := expectedECDSANextConsensus(ancestor.NextConsensus(), ancestor.Extra)
	if err != nil {
		return err
	}
	if actual := dbftutil.GetNextConsensusHash(vals); expected != actual {
		return fmt.Errorf("invalid NextConsensus in commit witness: expected %s, got %s", expected, actual)
	}
	if err := crypto.VerifyMultiBFT(HonestSealHashV0(target).Bytes(), vals, sigs); err != nil {
		return fmt.Errorf("%w: %s", errUnauthorizedSigner, err)
	}
	return nil
}

// VerifyCommitWitness verifies an off-header ExtraV3 Commit witness against header
// and its parent's committed ECDSA NextConsensus hash.
func (c *DBFT) VerifyCommitWitness(chain consensus.ChainHeaderReader, header *types.Header, witness []byte) error {
	if header == nil || header.Number == nil || header.Number.Sign() <= 0 {
		return errUnknownBlock
	}
	extra := dbftutil.Extra(header.Extra)
	if v, err := extra.ParseVersion(); err != nil || v != dbftutil.ExtraV3 {
		return fmt.Errorf("%w: expected %d", dbftutil.ErrUnexpectedExtraVersion, dbftutil.ExtraV3)
	}
	if ss := extra.SignatureScheme(); ss != dbftutil.ExtraV3ECDSAScheme {
		return fmt.Errorf("%w: expected %d, got %d", dbftutil.ErrUnexpectedBlockSignatureScheme, dbftutil.ExtraV3ECDSAScheme, ss)
	}
	parent := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1)
	if parent == nil {
		return consensus.ErrUnknownAncestor
	}
	return c.verifyECDSACommitWitness(header, parent, witness)
}

// verifyExtraV3LastCommit validates ExtraV3's LastCommit section against parent (H-1)
// and grandparent (H-2). When parent is pre-ExtraV3 (i.e. transition block H == NeoXPQAMEVBlock),
// LastCommit must be empty because parent is already self-certified.
func (c *DBFT) verifyExtraV3LastCommit(chain consensus.ChainHeaderReader, header *types.Header, parents []*types.Header, parent *types.Header) error {
	if !dbftutil.IsExtraV3(parent.Extra) || parent.Number.Sign() <= 0 {
		// Transition block (parent is ExtraV0/V1/V2) or post-genesis ExtraV3 block: LastCommit must be empty.
		if len(header.Extra) != dbftutil.HashableExtraV3Len {
			return fmt.Errorf("invalid ExtraV3 transition extra len: expected %d, got %d", dbftutil.HashableExtraV3Len, len(header.Extra))
		}
		return nil
	}
	parentExtra := dbftutil.Extra(parent.Extra)
	if _, err := parentExtra.ParseVersion(); err != nil {
		return fmt.Errorf("parent: %w", err)
	}
	if ss := parentExtra.SignatureScheme(); ss != dbftutil.ExtraV3ECDSAScheme {
		return fmt.Errorf("parent %w: expected %d, got %d", dbftutil.ErrUnexpectedBlockSignatureScheme, dbftutil.ExtraV3ECDSAScheme, ss)
	}
	var grandparent *types.Header
	if len(parents) >= 2 {
		grandparent = parents[len(parents)-2]
	} else {
		grandparent = chain.GetHeader(parent.ParentHash, parent.Number.Uint64()-1)
	}
	if grandparent == nil || grandparent.Number.Uint64() != parent.Number.Uint64()-1 || grandparent.Hash() != parent.ParentHash {
		return consensus.ErrUnknownAncestor
	}
	return c.verifyECDSACommitWitness(parent, grandparent, header.Extra[dbftutil.HashableExtraV3Len:])
}

// inturn returns whether specified consensus node was the first designated dBFT
// speaker for the specified block height.
func (c *DBFT) inturn(validatorIndex byte, blockNum uint64) bool {
	return blockNum%uint64(len(c.config.StandByValidators)) == uint64(validatorIndex)
}

func (c *DBFT) verifyExtra(sealHashBytes []byte, extra dbftutil.Extra, parentNextConsensus common.Hash, parentExtra dbftutil.Extra) error {
	v, err := extra.ParseVersion()
	if err != nil {
		return err
	}
	switch v {
	case dbftutil.ExtraV0:
		// Resolve the authorization key and check against signers.
		vals, sigs, err := extra.ECDSASigners(len(c.config.StandByValidators))
		if err != nil {
			return fmt.Errorf("failed to retrieve validators and signatures from header: %w", err)
		}
		nextConsensus := dbftutil.GetNextConsensusHash(vals)
		if parentNextConsensus != nextConsensus {
			return fmt.Errorf("invalid V0 NextConsensus retrieved from validators addresses: expected %s, got %s", parentNextConsensus, nextConsensus)
		}
		err = crypto.VerifyMultiBFT(sealHashBytes, vals, sigs)
		if err != nil {
			return fmt.Errorf("%w: %s", errUnauthorizedSigner, err)
		}
		return nil
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		switch ss := extra.SignatureScheme(); ss {
		case dbftutil.ExtraV1ECDSAScheme:
			vals, sigs, err := extra.ECDSASigners(len(c.config.StandByValidators))
			if err != nil {
				return fmt.Errorf("failed to retrieve validators and signatures from header: %w", err)
			}
			nextConsensus := dbftutil.GetNextConsensusHash(vals)

			// Retrieve backup NextConsensus for multisignature scheme from parent's Extra.
			pv, err := parentExtra.ParseVersion()
			if err != nil {
				return fmt.Errorf("parent: %w", err)
			}
			var expected common.Hash
			switch pv {
			case dbftutil.ExtraV0:
				expected = parentNextConsensus
			case dbftutil.ExtraV1, dbftutil.ExtraV2:
				var offset = dbftutil.ExtraVersionLen + dbftutil.ExtraV1SignatureSchemeLen
				expected.SetBytes(parentExtra[offset : offset+common.HashLength])
			default:
				return fmt.Errorf("%w of parent block: %d", dbftutil.ErrUnexpectedExtraVersion, pv)
			}

			if expected != nextConsensus {
				return fmt.Errorf("invalid NextConsensus retrieved from validators addresses: expected %s, got %s", expected, nextConsensus)
			}
			err = crypto.VerifyMultiBFT(sealHashBytes, vals, sigs)
			if err != nil {
				return fmt.Errorf("%w: %s", errUnauthorizedSigner, err)
			}
			return nil
		case dbftutil.ExtraV1ThresholdScheme:
			// Resolve the threshold signature and check against global public key.
			pub, sig, err := extra.ThresholdSigners()
			if err != nil {
				return fmt.Errorf("failed to retrieve validators and signatures from header: %w", err)
			}
			nextConsensus := dbftutil.GetNextConsensusHash([]dbftutil.Encodable{pub})
			if parentNextConsensus != nextConsensus {
				return fmt.Errorf("invalid NextConsensus retrieved from global public key: expected %s, got %s", parentNextConsensus, nextConsensus)
			}
			hash := new(bls12381.G2Affine)
			_, err = hash.SetBytes(sealHashBytes)
			if err != nil {
				return fmt.Errorf("seal hash is not a G2 point on BLS12-381: %w", err)
			}
			return pub.Verify(hash, sig, v == dbftutil.ExtraV1)
		default:
			return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedBlockSignatureScheme, ss)
		}
	default:
		return fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, v)
	}
}

// Prepare implements consensus.Engine, preparing all the consensus fields of the
// header for running the transactions on top.
func (c *DBFT) Prepare(chain consensus.ChainHeaderReader, header *types.Header) error {
	// Nonce (primary index) will be filled during consensus process, leave it empty
	// for now.
	header.Nonce = types.BlockNonce{}

	// Use this validator's actual difficulty for the target height (diffInTurn if
	// in-turn, diffNoTurn otherwise) so miner executes transactions under the exact
	// Difficulty that dBFT will place in the header if this node becomes Primary.
	header.Difficulty = new(big.Int).Set(diffInTurn)
	if header.Number != nil && header.Number.Sign() > 0 && c.backend != nil {
		c.lock.RLock()
		signer := c.signer
		c.lock.RUnlock()
		if signer != (common.Address{}) {
			if parent := chain.GetHeader(header.ParentHash, header.Number.Uint64()-1); parent != nil {
				if diff := c.calcDifficulty(signer, parent); diff != nil {
					header.Difficulty = diff
				}
			}
		}
	}

	// Set proper Extra version based on the proposal height. The rest components of
	// Header's Extra (validators addresses / global TPKE pub and validators
	// signatures) are treated as changeable and are not filled in during Prepare.
	if chain.Config().IsNeoXPQAMEV(header.Number) {
		header.Extra = []byte{byte(dbftutil.ExtraV3), byte(dbftutil.ExtraV3ECDSAScheme)}
	} else if chain.Config().IsNeoXAMEV(new(big.Int).Add(header.Number, bigOne)) {
		var extraVersion dbftutil.ExtraVersion
		if chain.Config().IsNeoXEthSig(new(big.Int).Add(header.Number, bigOne)) {
			extraVersion = dbftutil.ExtraV2
		} else {
			extraVersion = dbftutil.ExtraV1
		}
		var sigScheme dbftutil.ExtraV1SignatureScheme
		// Enforce multisignature block signing if we're not at NeoXAMEV yet.
		if c.config.enforceECDSASignatures || !chain.Config().IsNeoXAMEV(header.Number) {
			sigScheme = dbftutil.ExtraV1ECDSAScheme
		} else {
			sigScheme = dbftutil.ExtraV1ThresholdScheme
		}
		header.Extra = []byte{byte(extraVersion), byte(sigScheme)}
	} else {
		header.Extra = []byte{byte(dbftutil.ExtraV0)}
	}

	// Mix digest is reserved for now, set to empty
	header.MixDigest = common.Hash{}
	return nil
}

// Finalize implements consensus.Engine.
func (c *DBFT) Finalize(chain consensus.ChainHeaderReader, header *types.Header, state vm.StateDB, body *types.Body) {
	// No block rewards in PoA, so the state remains as is
}

// Authorize injects a private key into the consensus engine to mint new blocks
// with.
func (c *DBFT) Authorize(signer common.Address, signFn SignerFn, amevKeystore *antimev.KeyStore) {
	c.lock.Lock()
	defer c.lock.Unlock()

	c.signer = signer
	c.signFn = signFn
	c.amevKeystore = amevKeystore
}

// Start initializes last block cache, fetches fresh proposal from miner, starts
// DBFT engine event loop and starts dBFT consensus process.
func (c *DBFT) Start(chain ChainHeaderReader, inserter ChainInsertFn, fs FSWriter) {
	c.lifecycleMu.Lock()
	if c.closed.Load() || !c.dbftStarted.CompareAndSwap(false, true) {
		c.lifecycleMu.Unlock()
		return
	}
	c.wg.Add(1)
	c.lifecycleMu.Unlock()
	defer c.wg.Done()

	c.chain = chain
	c.blockQueue.fs = fs
	c.blockQueue.SetChain(chain, inserter)
	c.staticPool = newStaticPool(c.chain)

	// Start DKG task dispatcher prior to sealing proposal awaiting since new
	// block may be discovered during awaiting which may lead to DKG-related
	// transactions submission.
	c.wg.Add(2)
	go func() {
		defer c.wg.Done()
		c.dkgTaskExecutor()
	}()
	go func() {
		defer c.wg.Done()
		c.dkgTaskWatcher()
	}()

	// Current head of the header chain may be above the block chain, and
	// dBFT must always be based on the latest state data (i.e. blocks), thus,
	// retrieve current chain header to initialize context and wait until chain
	// will recover and process blocks up to the known and most fresh header.
	currHeader := chain.CurrentHeader()
	c.lastIndex = currHeader.Number.Uint64()
	c.lastTimestamp = currHeader.Time
	c.lastBlockHash = currHeader.Hash()
	c.lastBlockSealHash, _ = honestSealHash(currHeader) // no error is expected, currHeader is verified.
	c.lastBlockExtra = currHeader.Extra

	// Before consensus start we should wait for initial sealing proposal to be
	// initialised by miner. Start consensus once we have new sealing work in Seal.
	err := c.waitForNewSealingProposal(c.lastIndex+1, false)
	if err != nil {
		if errors.Is(err, errShutdown) {
			return
		}
		log.Crit("Failed to fetch latest sealing proposal",
			"index", c.lastIndex+1,
			"err", err.Error())
	}

	// Manually initialize static pool and DKG snapshot in case if waitForNewSealingProposal didn't call
	// postBlock callback. We're sure that state of the latest block is available by this moment,
	// miner guarantees that. We can't do it earlier because blocks chain may be out of sync compared to headers
	// chain, ref. 3721f549.
	if c.lastIndex == currHeader.Number.Uint64() {
		err := c.initStaticPool(currHeader, nil)
		if err != nil {
			log.Crit("failed to initialize static pool",
				"height", c.lastIndex,
				"hash", c.lastBlockHash,
				"error", err)
		}
		if c.shouldRunDKG(currHeader) {
			c.lock.RLock()
			ks := c.amevKeystore
			c.lock.RUnlock()
			err := c.handleDKG(c.dkgSnapshot, ks, currHeader, nil, false)
			if err != nil {
				log.Error("Failed to initialize DKG snapshot",
					"height", currHeader.Number.Uint64(),
					"err", err.Error())
			}
		}
	}

	// Subscribe for minted blocks and beacon events right before eventLoop starts.
	c.chainHeadSub = c.chain.SubscribeChainHeadEvent(c.chainHeadEvents)
	if c.beacon != nil {
		c.blobSub = c.beacon.SubscribeBlobEvents(c.blobEvents)
		c.pqSidecarSub = c.beacon.SubscribePQSidecarEvents(c.pqSidecarEvents)
		c.syncingSub = c.beacon.SubscribeSyncingEvents(c.syncingEvents)
	}

	log.Info("Starting dBFT engine",
		"last height", c.lastIndex,
		"last timestamp", c.lastTimestamp)
	c.dbft.Start(c.lastTimestamp * NsInS)
	c.updateStatus()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.eventLoop()
	}()
}

// Seal implements consensus.Engine, attempting to create a sealed block using
// the local signing credentials.
func (c *DBFT) Seal(chain consensus.ChainHeaderReader, b *types.Block, results chan<- *types.Block) error {
	// Coinbase must be configured by miner and fetched from the node's config, do not change it.
	if b.Coinbase().Cmp(common.Address{}) == 0 {
		return errors.New("unexpected empty Coinbase in sealing task")
	}

	// Save proposal so that the most fresh data will be available for dBFT once
	// the new block should be created.
	c.lastProposalLock.Lock()
	c.lastProposal = b
	c.lastProposalLock.Unlock()

	return nil
}

// waitForNewSealingProposal allows background lastProposal update and wait for
// new suitable proposal for the desired height (or upper).
func (c *DBFT) waitForNewSealingProposal(desiredHeight uint64, updateContext bool) error {
	log.Info("Fetching latest sealing proposal",
		"desired number", desiredHeight)
	var lastProposal *types.Block
	// Wait here...
	for {
		if !c.syncing() {
			c.lastProposalLock.RLock()
			if c.lastProposal != nil && c.lastProposal.NumberU64() >= desiredHeight {
				lastProposal = c.lastProposal
			}
			c.lastProposalLock.RUnlock()
			if lastProposal != nil {
				break
			}
		}
		select {
		case <-c.quit:
			return errShutdown
		case <-time.After(time.Second):
		}
	}

	// And then retrieve proposal and check it.
	b := lastProposal
	if b.NumberU64() > c.lastIndex+1 {
		log.Info("New chain segment detected",
			"dBFT latest block index", c.lastIndex,
			"sealing proposal index", b.NumberU64())
		ltstHeader := c.chain.GetHeaderByNumber(b.NumberU64() - 1)
		if ltstHeader == nil {
			return fmt.Errorf("failed to get parent header at height %d for sealing proposal", b.NumberU64()-1)
		}
		c.postBlock(ltstHeader, nil)
	}

	if b.ParentHash().Cmp(c.lastBlockHash) != 0 {
		// In case of chain reorg it may happen that DBFT last block cache stores
		// outdated parent hash and Extra, thus, if the rest of new parent information
		// is valid, then use it to construct new sealing proposal.
		parent := c.chain.GetHeaderByHash(b.ParentHash())
		if parent == nil {
			return fmt.Errorf("can't verify sealing task: failed to get parent from chain: expected %s, got %s", c.lastBlockHash, b.ParentHash())
		}
		// Parent hash is constant for ExtraV3 and for post-NeoXAMEV threshold-signed parents.
		if dbftutil.IsExtraV3(parent.Extra) {
			return fmt.Errorf("invalid sealing task: parent hash mismatch for ExtraV3 parent: expected %s, got %s", c.lastBlockHash, b.ParentHash())
		}
		if c.chain.Config().IsNeoXAMEV(new(big.Int).Sub(b.Number(), bigOne)) && dbftutil.Extra(parent.Extra).SignatureScheme() == dbftutil.ExtraV1ThresholdScheme {
			return fmt.Errorf("invalid sealing task: parent hash mismatch with NeoXAMEV fork enabled and threshold signature scheme: expected %s, got %s", c.lastBlockHash, b.ParentHash())
		}

		actual, err := honestSealHash(parent)
		if err != nil {
			return fmt.Errorf("invalid sealing task: failed to calculate Parent honest seal hash: %w", err)
		}
		if !bytes.Equal(c.lastBlockSealHash, actual) {
			return fmt.Errorf("invalid sealing task: invalid Parent honest seal hash: expected %s, got %s", hex.EncodeToString(c.lastBlockSealHash), hex.EncodeToString(actual))
		}
		log.Info("Update cached dBFT last block information",
			"number", c.lastIndex,
			"old hash", c.lastBlockHash,
			"new hash", b.ParentHash(),
			"seal hash", hex.EncodeToString(c.lastBlockSealHash))
		c.lastBlockHash = b.ParentHash()
		c.lastBlockExtra = parent.Extra
	}

	c.sealingProposal = lastProposal.Header()
	c.sealingTransactions = lastProposal.Transactions()
	log.Info("Sealing proposal updated",
		"number", c.sealingProposal.Number,
		"sealhash", c.SealHash(c.sealingProposal),
		"parent hash", c.sealingProposal.ParentHash,
		"txs", len(c.sealingTransactions))

	if updateContext {
		// dBFT can't update its PrevHash in the middle of consensus process, thus,
		// update it manually to keep it in sync with the actual last block hash in
		// case of chain reorgs (it's thread-safe to perform it here, because eventLoop
		// is waiting for the end of Seal in this case).
		c.dbft.Context.PrevHash = c.lastBlockHash
	}

	return nil
}

func (c *DBFT) eventLoop() {
	c.eventLoopRunning.Store(true)
	defer c.status.Store(nil)
	log.Info("dBFT event loop started")

events:
	for {
		oldView := c.dbft.ViewNumber
		select {
		case <-c.quit:
			log.Info("Shutting down dBFT event loop")
			break events
		case <-c.dbft.Timer.C():
			h, v := c.dbft.Timer.Height(), c.dbft.Timer.View()
			log.Debug("timer fired",
				"height", h,
				"view", uint(v))
			c.dbft.OnTimeout(h, v)
		case msg := <-c.messages:
			fields := []any{
				"from", msg.message.ValidatorIndex,
				"type", msg.Type().String(),
			}

			if msg.Type() == dbft.RecoveryMessageType {
				rec := msg.GetRecoveryMessage().(*recoveryMessage)
				if rec.PreparationHashExt == nil {
					req := rec.GetPrepareRequest(&msg, c.dbft.Validators, uint16(c.dbft.PrimaryIndex))
					if req != nil {
						h := req.Hash()
						rec.PreparationHashExt = &h
					}
				}

				fields = append(fields,
					"#preparation", len(rec.PreparationPayloads),
					"#commit", len(rec.CommitPayloads),
					"#changeview", len(rec.ChangeViewPayloads),
					"#request", rec.PrepareRequest != nil,
					"#hash", rec.PreparationHashExt != nil)
			}
			log.Debug("received message", fields...)
			c.dbft.OnReceive(&msg)
		case blobHashes := <-c.blobEvents:
			ctx := c.dbft.Context
			pReq := ctx.PreparationPayloads[ctx.PrimaryIndex]
			if pReq == nil { // not received yet.
				continue
			}
			var (
				req       = pReq.GetPrepareRequest().(*prepareRequest)
				requested bool
			)
			if len(req.missingBlobs) == 0 {
				continue
			}
			for _, h := range blobHashes {
				if _, ok := req.missingBlobs[h]; ok {
					delete(req.missingBlobs, h)
					requested = true
				}
			}
			if !requested {
				continue
			}

			// Once all missing blobs and PQ sidecars are collected, notify consensus about all missing transactions at once.
			if len(req.missingBlobs) == 0 && len(req.missingPQSidecars) == 0 {
				for _, i := range req.missingTxs {
					c.dbft.OnTransaction(req.Txs[i]) // the transaction itself (without sidecars) is already present in PrepareRequest.
				}
				clear(req.missingTxs)
			}

		case pqHashes := <-c.pqSidecarEvents:
			ctx := c.dbft.Context
			pReq := ctx.PreparationPayloads[ctx.PrimaryIndex]
			if pReq == nil { // not received yet.
				continue
			}
			var (
				req       = pReq.GetPrepareRequest().(*prepareRequest)
				requested bool
			)
			if len(req.missingPQSidecars) == 0 {
				continue
			}
			for _, h := range pqHashes {
				if _, ok := req.missingPQSidecars[h]; ok {
					delete(req.missingPQSidecars, h)
					requested = true
				}
			}
			if !requested {
				continue
			}

			// Once all missing blobs and PQ sidecars are collected, notify consensus about all missing transactions at once.
			if len(req.missingBlobs) == 0 && len(req.missingPQSidecars) == 0 {
				for _, i := range req.missingTxs {
					c.dbft.OnTransaction(req.Txs[i])
				}
				clear(req.missingTxs)
			}

		case h := <-c.chainHeadEvents:
			c.handleChainBlock(h.Header, true)
		case err := <-c.chainHeadSub.Err():
			// System has stopped.
			log.Info("Stopping dBFT event loop since block subscriptions are stopped")
			if err != nil {
				log.Info("Block subscriptions error",
					"error", err.Error())
			}
			break events
		case ev := <-c.syncingEvents:
			switch ev {
			case false:
				if latest := c.chain.CurrentBlock(); latest != nil {
					c.handleChainBlock(latest, false)
				}
			default:
			}
		}
		// Always process block event if there is any, we can add one above or external
		// services can add several blocks during message processing.
		var latestBlock core.ChainHeadEvent
	syncLoop:
		for {
			select {
			case latestBlock = <-c.chainHeadEvents:
			default:
				break syncLoop
			}
		}
		if latestBlock.Header != nil {
			c.handleChainBlock(latestBlock.Header, true)
		}
		newView := c.dbft.ViewNumber
		c.updateStatus()
		// If ChangeView has happened, we always need to wait for the new proposal
		// from miner.
		if newView > oldView {
			c.clearSealingState()
			c.pinActivePQSidecars(nil)
			log.Info("Change view detected, waiting for new sealing task to be submitted by miner", "old view", oldView, "new view", newView)
			// The new miner logic will not refresh the proposal automatically, thus we need to request here.
			c.lastProposalLock.Lock()
			c.lastProposal = nil
			c.lastProposalLock.Unlock()
			err := c.refreshProposal()
			if err != nil {
				log.Error("Failed to request sealing proposal after view change", "err", err.Error())
			}
			// Then wait for the new proposal to be submitted by miner and update dBFT context with the new proposal data.
			err = c.waitForNewSealingProposal(uint64(c.dbft.Context.BlockIndex), true)
			if err != nil {
				if errors.Is(err, errShutdown) {
					break events
				}
				log.Crit("Failed to fetch latest sealing proposal",
					"index", c.dbft.Context.BlockIndex,
					"err", err.Error())
			}
			log.Info("Start dBFT process for updated sealing work",
				"index", c.dbft.Context.BlockIndex,
				"view", newView,
			)
		}
	}
	c.chainHeadSub.Unsubscribe()
	if c.blobSub != nil {
		c.blobSub.Unsubscribe()
	}
	if c.pqSidecarSub != nil {
		c.pqSidecarSub.Unsubscribe()
	}
	if c.syncingSub != nil {
		c.syncingSub.Unsubscribe()
	}
	c.eventLoopRunning.Store(false)
	log.Info("dBFT event loop stopped")
}

// OnPayload handles Payload receive.
func (c *DBFT) OnPayload(cp *dbftproto.Message) error {
	if c.dbft == nil || !c.eventLoopRunning.Load() {
		log.Debug("Skip dBFT payload handling: dBFT event loop is inactive or not started yet", "hash", cp.Hash())
		return nil
	}
	if c.syncing() {
		log.Debug("Skip dBFT payload handling due to sync", "hash", cp.Hash())
		return nil
	}

	p := payloadFromMessage(cp, c.getBlockExtraVersion)
	// decode payload data into message
	if err := p.decodeData(); err != nil {
		log.Info("can't decode payload data", "hash", cp.Hash(), "error", err)
		return nil
	}

	if err := c.validatePayload(p); err != nil {
		log.Info("Can't validate payload", "hash", cp.Hash(), "err", err)
		return nil
	}

	select {
	case c.messages <- *p:
	case <-c.quit:
	}
	return nil
}

func (c *DBFT) getBlockExtraVersion(height *big.Int) dbftutil.ExtraVersion {
	if c.chain.Config().IsNeoXPQAMEV(height) {
		return dbftutil.ExtraV3
	}
	if c.chain.Config().IsNeoXEthSig(height) || c.chain.Config().IsNeoXEthSig(new(big.Int).Add(height, bigOne)) {
		return dbftutil.ExtraV2
	}
	if c.chain.Config().IsNeoXAMEV(height) || c.chain.Config().IsNeoXAMEV(new(big.Int).Add(height, bigOne)) {
		return dbftutil.ExtraV1
	}
	return dbftutil.ExtraV0
}

// FilterMissingBlob is a dBFT helper to filter blob hashes that are known as missing.
func (c *DBFT) FilterMissingBlob(blobHashes []common.Hash) []common.Hash {
	if c.dbft == nil || !c.dbftStarted.Load() {
		return nil
	}

	known := make([]common.Hash, 0, len(blobHashes))
	cbList := c.blobCbList.Load()
	if cbList != nil {
		for _, h := range blobHashes {
			if slices.Contains(cbList.([]common.Hash), h) {
				known = append(known, h)
			}
		}
	}
	return known
}

// FilterMissingPQSidecar is a dBFT helper to filter PQ sidecar hashes that are known as missing.
func (c *DBFT) FilterMissingPQSidecar(hashes []common.Hash) []common.Hash {
	if c.dbft == nil || !c.dbftStarted.Load() {
		return nil
	}

	known := make([]common.Hash, 0, len(hashes))
	cbList := c.pqSidecarCbList.Load()
	if cbList != nil {
		for _, h := range hashes {
			if slices.Contains(cbList.([]common.Hash), h) {
				known = append(known, h)
			}
		}
	}
	return known
}

func payloadFromMessage(ep *dbftproto.Message, getBlockExtraVersion func(*big.Int) dbftutil.ExtraVersion) *Payload {
	return &Payload{
		Message: *ep,
		message: message{
			getBlockExtraVersion: getBlockExtraVersion,
		},
	}
}

func (c *DBFT) validatePayload(p *Payload) error {
	h := c.chain.CurrentBlock().Number.Uint64()
	if p.message.BlockIndex == 0 || p.message.BlockIndex > math.MaxUint32 || p.message.BlockIndex > h+maxFutureConsensusBlocks {
		return fmt.Errorf("message block index %d out of allowed range (head %d)", p.message.BlockIndex, h)
	}
	validators, err := c.backend.GetValidatorsSortedByBlockNumber(h)
	if err != nil {
		return fmt.Errorf("failed to get next block validators: %w", err)
	}
	if int(p.message.ValidatorIndex) >= len(validators) {
		return fmt.Errorf("invalid message validator index: validators count is %d, requested %d", len(validators), p.message.ValidatorIndex)
	}

	val := validators[p.message.ValidatorIndex]
	if p.Sender != val {
		return fmt.Errorf("message sender is not a validator: expected %s, got %s", val, p.Sender)
	}

	return nil
}

func (c *DBFT) newConsensusPayloadCb(ctx *dbft.Context[common.Hash, *types.Transaction], t dbft.MessageType, msg any) dbft.ConsensusPayload[common.Hash, *types.Transaction] {
	var cp = new(Payload)
	cp.BlockIndex = uint64(ctx.BlockIndex)
	cp.message.ValidatorIndex = byte(ctx.MyIndex)
	cp.message.ViewNumber = ctx.ViewNumber
	cp.message.Type = messageType(t)
	cp.msgPayload = msg

	cp.Message.ValidBlockStart = 0
	cp.Message.ValidBlockEnd = uint64(ctx.BlockIndex)
	cp.Message.Sender = ctx.Validators[ctx.MyIndex].(*PublicKey).Account

	return cp
}

func (c *DBFT) handleChainBlock(h *types.Header, checkForSync bool) {
	// A short path if miner is not active and the node is in the process of block
	// sync. In this case dBFT can't react properly on the newcoming blocks since no
	// sealing task is expected from miner.
	if checkForSync && c.syncing() {
		log.Info("Skipping dBFT block callback due to sync",
			"block index", h.Number.Int64(),
			"dbft index", c.dbft.BlockIndex,
		)
		return
	}

	// We can get our own block here, so check for index.
	if uint32(h.Number.Uint64()) >= c.dbft.BlockIndex {
		log.Info("New block in the chain",
			"dbft index", c.dbft.BlockIndex,
			"chain index", c.chain.CurrentBlock().Number.Uint64(),
			"hash", h.Hash().String(),
			"parent hash", h.ParentHash.String(),
			"primary", h.Primary(),
			"coinbase", h.Coinbase,
			"mix digest", h.MixDigest.String())
		c.postBlock(h, nil)

		err := c.waitForNewSealingProposal(c.lastIndex+1, false)
		if err != nil {
			if errors.Is(err, errShutdown) {
				return
			}
			log.Crit("Failed to fetch latest sealing proposal",
				"index", c.lastIndex+1,
				"err", err.Error())
		}
		c.dbft.Reset(c.lastTimestamp * NsInS)
	}
}

// CalcDifficulty is the difficulty adjustment algorithm. It returns the difficulty
// that a new block should have assuming that the authorized node will be a speaker
// in the consensus round when the new block is accepted. And thus, the returned
// value may be different from the actual new block difficulty. The difficulty
// adjustment algorithm is the following:
// * DIFF_NOTURN(2) if BLOCK_NUMBER % SIGNER_COUNT != SIGNER_INDEX
// * DIFF_INTURN(1) if BLOCK_NUMBER % SIGNER_COUNT == SIGNER_INDEX
func (c *DBFT) CalcDifficulty(chain consensus.ChainHeaderReader, time uint64, parent *types.Header) *big.Int {
	c.lock.RLock()
	signer := c.signer
	c.lock.RUnlock()
	return c.calcDifficulty(signer, parent)
}

func (c *DBFT) calcDifficulty(signer common.Address, parent *types.Header) *big.Int {
	h := parent.Number.Uint64()
	vals, err := c.backend.GetValidatorsSortedByBlockNumber(h)
	if err != nil {
		return nil
	}
	var signerIdx = -1
	for i, v := range vals {
		if v == signer {
			signerIdx = i
			break
		}
	}
	return c.getDifficulty(signerIdx, parent.Number.Uint64()+1)
}

func (c *DBFT) getDifficulty(signerIdx int, blockNum uint64) *big.Int {
	if signerIdx != -1 && c.inturn(byte(signerIdx), blockNum) {
		return new(big.Int).Set(diffInTurn)
	}
	return new(big.Int).Set(diffNoTurn)
}

// SealHash returns the hash of a block prior to it being sealed. It implements
// consensus.Engine interface.
func (c *DBFT) SealHash(header *types.Header) common.Hash {
	return WorkerSealHash(header)
}

// WorkerSealHash returns the hash of a header prior to it being sealed. WorkerSealHash is
// override to exclude those header fields that will be changed by dBFT during
// block sealing: MixDigest, Nonce and last [crypto.SignatureLength] bytes of
// Extra.
//
// Be careful no to use WorkerSealHash anywhere where "the honest" WorkerSealHash is required.
func WorkerSealHash(header *types.Header) (hash common.Hash) {
	hasher := sha3.NewLegacyKeccak256()
	encodeUnchangeableHeader(hasher, header)
	hasher.(crypto.KeccakState).Read(hash[:])
	return hash
}

// encodeUnchangeableHeader encodes those header fields that won't be changed by
// dBFT during block sealing: every header field except MixDigest, Nonce
// and the whole Extra. Note that it does not match the behaviour of encodeSigHeader.
func encodeUnchangeableHeader(w io.Writer, header *types.Header) {
	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		// Do not include extra to worker's hash since miner doesn't set extra version,
		// hence, finalized tasks won't be recognizable my miner.
	}
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}
	if header.WithdrawalsHash != nil {
		enc = append(enc, header.WithdrawalsHash)
	}
	if header.BlobGasUsed != nil {
		enc = append(enc, header.BlobGasUsed)
	}
	if header.ExcessBlobGas != nil {
		enc = append(enc, header.ExcessBlobGas)
	}
	if header.ParentBeaconRoot != nil {
		enc = append(enc, header.ParentBeaconRoot)
	}
	if header.RequestsHash != nil {
		enc = append(enc, header.RequestsHash)
	}
	if header.BlockAccessListHash != nil {
		enc = append(enc, header.BlockAccessListHash)
	}
	if header.SlotNumber != nil {
		enc = append(enc, header.SlotNumber)
	}
	if err := rlp.Encode(w, enc); err != nil {
		panic("can't encode: " + err.Error())
	}
}

func honestSealHash(header *types.Header) ([]byte, error) {
	var (
		extra    = dbftutil.Extra(header.Extra)
		sealHash []byte
	)
	v, err := extra.ParseVersion()
	if err != nil {
		return nil, err
	}
	switch v {
	case dbftutil.ExtraV0, dbftutil.ExtraV3:
		sealHash = HonestSealHashV0(header).Bytes()
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		switch ss := extra.SignatureScheme(); ss {
		case dbftutil.ExtraV1ECDSAScheme:
			sealHash = HonestSealHashV0(header).Bytes()
		case dbftutil.ExtraV1ThresholdScheme:
			b := HonestSealHashV1(header).Bytes()
			sealHash = b[:]
		default:
			return sealHash, fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedBlockSignatureScheme, ss)
		}
	default:
		return sealHash, fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, v)
	}
	return sealHash, nil
}

// HonestSealHashV0 returns the hash of a block prior to it being sealed. It differs
// from WorkerSealHash in that all block fields except Extra's signature bytes are being
// hashed. This hash represents a Keccaak256 hash of header.
func HonestSealHashV0(header *types.Header) (hash common.Hash) {
	hasher := sha3.NewLegacyKeccak256()
	EncodeSigHeader(hasher, header)
	hasher.(crypto.KeccakState).Read(hash[:])
	return hash
}

// HonestSealHashV1 returns the hash of a block prior to it being sealed. It differs
// from WorkerSealHash in that all block fields except Extra's signature bytes are being
// hashed. This hash represents a G2 point on BLS12381 curve.
func HonestSealHashV1(header *types.Header) *bls12381.G2Affine {
	res, _ := bls12381.HashToG2(dbftRLP(header), tpke.Domain)
	return &res
}

// dbftRLP returns the rlp bytes which needs to be signed for the proof-of-authority
// sealing. The RLP to sign consists of the entire header apart from the 65 byte signature
// contained at the end of the extra data.
//
// Note, the method requires the extra data to be at least 1 byte, otherwise it
// panics. This is done to avoid accidentally using both forms (signature present
// or not), which could be abused to produce different hashes for the same header.
func dbftRLP(header *types.Header) []byte {
	b := new(bytes.Buffer)
	EncodeSigHeader(b, header)
	return b.Bytes()
}

func EncodeSigHeader(w io.Writer, header *types.Header) {
	var hashableExtraLen int
	switch v := dbftutil.Extra(header.Extra).Version(); v {
	case dbftutil.ExtraV0:
		hashableExtraLen = dbftutil.HashableExtraV0Len
	case dbftutil.ExtraV1, dbftutil.ExtraV2:
		hashableExtraLen = dbftutil.HashableExtraV1Len
	case dbftutil.ExtraV3:
		hashableExtraLen = len(header.Extra)
	default:
		panic(fmt.Errorf("%w: %d", dbftutil.ErrUnexpectedExtraVersion, v)) // a dangerous program bug
	}
	enc := []interface{}{
		header.ParentHash,
		header.UncleHash,
		header.Coinbase,
		header.Root,
		header.TxHash,
		header.ReceiptHash,
		header.Bloom,
		header.Difficulty,
		header.Number,
		header.GasLimit,
		header.GasUsed,
		header.Time,
		header.Extra[:hashableExtraLen], // Yes, this will panic if extra is too short
		header.MixDigest,
		header.Nonce,
	}
	if header.BaseFee != nil {
		enc = append(enc, header.BaseFee)
	}
	if header.WithdrawalsHash != nil {
		enc = append(enc, header.WithdrawalsHash)
	}
	if header.BlobGasUsed != nil {
		enc = append(enc, header.BlobGasUsed)
	}
	if header.ExcessBlobGas != nil {
		enc = append(enc, header.ExcessBlobGas)
	}
	if header.ParentBeaconRoot != nil {
		enc = append(enc, header.ParentBeaconRoot)
	}
	if header.RequestsHash != nil {
		enc = append(enc, header.RequestsHash)
	}
	if header.BlockAccessListHash != nil {
		enc = append(enc, header.BlockAccessListHash)
	}
	if header.SlotNumber != nil {
		enc = append(enc, header.SlotNumber)
	}
	if err := rlp.Encode(w, enc); err != nil {
		panic("can't encode: " + err.Error())
	}
}

// Close implements consensus.Engine.
func (c *DBFT) Close() error {
	c.closeOnce.Do(func() {
		c.lifecycleMu.Lock()
		c.closed.Store(true)
		started := c.dbftStarted.CompareAndSwap(true, false)
		c.lifecycleMu.Unlock()
		if started {
			log.Info("Shutting down dBFT engine")
			close(c.quit)
			c.wg.Wait()
			c.status.Store(nil)
			close(c.dkgTaskExecutorCh)
			close(c.dkgTaskWatcherCh)
			c.scope.Close()
		}
		log.Info("dBFT engine stopped")
	})
	return nil
}

// SubscribeEnvelopeEvent creates a subscription that fires for all new envelopes that enter the consensus engine.
func (c *DBFT) SubscribeEnvelopeEvent(ch chan<- []*antimev.EnvelopeInfo) event.Subscription {
	return c.scope.Track(c.envelopeFeed.Subscribe(ch))
}

// getGlobalPublicKey returns TPKE global public key. If state is provided, then this state
// is used to recalculate local key based on the KeyManagement contract state. If state is
// not provided, then the node's local keystore is used to retrieve global public key.
func (c *DBFT) getGlobalPublicKey(h *types.Header, s *state.StateDB) (*tpke.PublicKey, error) {
	// Replace anti-MEV keystore and DKG snapshot with a temporary copy to avoid
	// original keystore modification.
	snapshot := c.dkgSnapshot.Copy()
	c.lock.RLock()
	if c.amevKeystore == nil {
		c.lock.RUnlock()
		return nil, antimev.ErrNoPubKey
	}
	keystore := c.amevKeystore.Copy()
	c.lock.RUnlock()

	err := c.handleDKG(snapshot, keystore, h, s.Copy(), true)
	if err != nil {
		return nil, fmt.Errorf("failed to handle DKG at %d: %w", h.Number.Uint64(), err)
	}

	// Recalculate global public key for the next block based on this state.
	pub, err := keystore.GlobalPublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get public key from keystore: %w", err)
	}
	return pub, nil
}

// getNextConsensus calculates NextConsensus hash based on the provided block height
// and DB state of this block wrt NeoXAMEV fork. It does not modify the provided
// state, so the provided state may safely be reused for further block processing.
// It always returns multisignature NextConsensus and optionally threshold
// NextConsensus (if NeoXAMEV fork is enabled and no error has encountered during
// calculation).
func (c *DBFT) getNextConsensus(h *types.Header, s *state.StateDB) (common.Hash, common.Hash) {
	var multisig, threshold common.Hash
	nextVals, err := c.backend.GetValidatorsSortedByState(s.Copy(), h)
	if err != nil {
		log.Crit("Failed to compute next block validators",
			"err", err)
	}
	multisig = dbftutil.GetNextConsensusHash(nextVals)
	nextHeight := new(big.Int).Add(h.Number, bigOne)
	if !c.chain.Config().IsNeoXAMEV(nextHeight) || c.chain.Config().IsNeoXPQAMEV(nextHeight) {
		return multisig, threshold
	}
	pub, err := c.getGlobalPublicKey(h, s)
	if err != nil {
		// Do not treat this error as critical because for case of ExtraV1 fallback signing
		// scheme an error is allowed during NextConsensus calculation. Just return an empty
		// value.
		log.Error("failed to retrieve global public key to construct next consensus",
			"err", err)
	} else {
		threshold = dbftutil.GetNextConsensusHash([]dbftutil.Encodable{pub})
	}
	return multisig, threshold
}

func unpackContractExecutionResult(res interface{}, result *core.ExecutionResult, contractAbi abi.ABI, method string) error {
	if len(result.Revert()) > 0 {
		reason, errUnpack := abi.UnpackRevert(result.Revert())
		if errUnpack == nil {
			return fmt.Errorf("%w: %v", vm.ErrExecutionReverted, reason)
		} else {
			return fmt.Errorf("%w, failed to unpack revert reason: %w", vm.ErrExecutionReverted, errUnpack)
		}
	}
	return contractAbi.UnpackIntoInterface(&res, method, result.Return())
}

// Status returns the current status of the dBFT engine.
func (c *DBFT) Status() *dbftproto.NodeInfo {
	if !c.dbftStarted.Load() {
		return nil
	}
	status := c.status.Load()
	if status == nil {
		return nil
	}

	snapshot := *status
	return &snapshot
}

func (c *DBFT) updateStatus() {
	var role string
	switch {
	case c.dbft.IsPrimary():
		role = "Primary"
	case c.dbft.Context.WatchOnly():
		role = "WatchOnly"
	default:
		role = "Backup"
	}

	c.status.Store(&dbftproto.NodeInfo{
		Height: c.dbft.BlockIndex,
		View:   uint(c.dbft.ViewNumber),
		Index:  c.dbft.MyIndex,
		Role:   role,
	})
}
