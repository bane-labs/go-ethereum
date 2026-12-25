package eth

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/antimev"
	beaconImpl "github.com/ethereum/go-ethereum/beacon/impl"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/ethereum/go-ethereum/eth/downloader"
	beaconproto "github.com/ethereum/go-ethereum/eth/protocols/beacon"
	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/params"
)

type nopSyncDownloader struct{}

func (nopSyncDownloader) SubscribeSyncEvents(ch chan<- downloader.SyncEvent) event.Subscription {
	return event.NewSubscription(func(quit <-chan struct{}) error {
		<-quit
		return nil
	})
}

func TestVerifyInboundPQSidecarHardening(t *testing.T) {
	// Generate a 1-node PQ committee (fast for unit tests).
	var seed [pqtpke.MasterSeedSize]byte
	seed[0] = 0x11
	pk, _ := pqtpke.DeriveKeypair(seed)
	committee, err := pqtpke.NewCommitteePublicKey(1, []pqtpke.NodePublicKey{{ID: 1, KEMPK: pqtpke.PackPublicKey(pk)}})
	if err != nil {
		t.Fatalf("NewCommitteePublicKey: %v", err)
	}

	fundedKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey(funded): %v", err)
	}
	fundedAddr := crypto.PubkeyToAddress(fundedKey.PublicKey)

	poorKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey(poor): %v", err)
	}
	poorAddr := crypto.PubkeyToAddress(poorKey.PublicKey)

	blacklistedKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey(blacklisted): %v", err)
	}
	blacklistedAddr := crypto.PubkeyToAddress(blacklistedKey.PublicKey)

	const currentRound = uint32(3)
	zeroTime := uint64(0)
	cfg := *params.TestChainConfig
	cfg.ShanghaiTime = &zeroTime
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(0)
	cfg.NeoXPQAMEVBlock = big.NewInt(0)

	gspec := &core.Genesis{
		Config: &cfg,
		Alloc: types.GenesisAlloc{
			fundedAddr:      {Balance: new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether)), Nonce: 2},
			poorAddr:        {Balance: big.NewInt(1)},
			blacklistedAddr: {Balance: new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether))},
			systemcontracts.KeyManagementProxyHash: {
				Balance: big.NewInt(0),
				Storage: map[common.Hash]common.Hash{
					{}: common.BigToHash(big.NewInt(int64(currentRound))),
				},
			},
			systemcontracts.PolicyProxyHash: {
				Balance: big.NewInt(0),
				Storage: map[common.Hash]common.Hash{
					systemcontracts.GetBaseFeeStateHash():                  common.BigToHash(big.NewInt(1_000_000_000)),
					systemcontracts.GetMinGasTipCapStateHash():             common.BigToHash(big.NewInt(1_000_000_000)),
					systemcontracts.GetEnvelopeFeeStateHash():              common.BigToHash(big.NewInt(1_000_000_000)),
					systemcontracts.GetBlackListStateHash(blacklistedAddr): common.BigToHash(big.NewInt(1)),
				},
			},
		},
	}

	db := rawdb.NewMemoryDatabase()
	bc, err := core.NewBlockChain(db, gspec, ethash.NewFaker(), nil)
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer bc.Stop()

	e := &Ethereum{
		blockchain: bc,
	}
	e.beacon = beaconImpl.New(e, nopSyncDownloader{}, nil, common.Address{}, nil, nil, nil)
	defer e.beacon.Close()
	e.APIBackend = &EthAPIBackend{
		eth: e,
		pqCommitteeCache: map[uint32]*pqtpke.CommitteePublicKey{
			currentRound: committee,
		},
	}

	makeSignedPacket := func(priv *ecdsa.PrivateKey, addr common.Address, epoch uint32, gasLimit uint32, nonce uint64) *beaconproto.PendingPQSidecar {
		t.Helper()
		_, rawSidecar, sidecarHash, _, envCtx, err := antimev.PQEncryptTx(committee, epoch, gasLimit, addr, nonce, []byte("inner-tx"))
		if err != nil {
			t.Fatalf("PQEncryptTx: %v", err)
		}
		sig, err := crypto.Sign(antimev.PQUploadAuthDigest(bc.Config().ChainID, epoch, sidecarHash).Bytes(), priv)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		ctxBytes := envCtx.Bytes()
		return &beaconproto.PendingPQSidecar{
			Epoch:   epoch,
			Context: ctxBytes[:],
			AuthSig: sig,
			Raw:     rawSidecar,
		}
	}

	// 1. Valid packet passes and preserves AuthSig.
	validPkt := makeSignedPacket(fundedKey, fundedAddr, currentRound, antimev.MinEncryptedGasLimit, 2)
	entry, err := e.verifyInboundPQSidecar(validPkt)
	if err != nil {
		t.Fatalf("expected valid packet to pass, got %v", err)
	}
	if len(entry.AuthSig) != 65 || entry.Sender != fundedAddr {
		t.Fatalf("unexpected entry: sender=%s authSigLen=%d", entry.Sender, len(entry.AuthSig))
	}

	// 2. Missing or forged AuthSig triggers errPQPeerMisbehavior.
	noSig := *validPkt
	noSig.AuthSig = nil
	if _, err := e.verifyInboundPQSidecar(&noSig); !errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("missing AuthSig expected errPQPeerMisbehavior, got %v", err)
	}
	badSig := *validPkt
	badSig.AuthSig = append([]byte(nil), validPkt.AuthSig...)
	badSig.AuthSig[0] ^= 0xff
	if _, err := e.verifyInboundPQSidecar(&badSig); !errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("forged AuthSig expected errPQPeerMisbehavior, got %v", err)
	}

	// 3. Zero sender address triggers errPQPeerMisbehavior.
	zeroCtx := antimev.BuildPQEnvelopeContext(currentRound, antimev.MinEncryptedGasLimit, common.Hash{}, common.Address{}, 0).Bytes()
	zeroPkt := *validPkt
	zeroPkt.Context = zeroCtx[:]
	if _, err := e.verifyInboundPQSidecar(&zeroPkt); !errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("zero sender expected errPQPeerMisbehavior, got %v", err)
	}

	// 4. Below-minimum GasLimit triggers errPQPeerMisbehavior.
	lowGas := makeSignedPacket(fundedKey, fundedAddr, currentRound, antimev.MinEncryptedGasLimit-1, 2)
	if _, err := e.verifyInboundPQSidecar(lowGas); !errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("low gas expected errPQPeerMisbehavior, got %v", err)
	}

	// 5. Historical/wrong epoch is rejected cleanly (NOT errPQPeerMisbehavior).
	staleEpoch := makeSignedPacket(fundedKey, fundedAddr, currentRound-1, antimev.MinEncryptedGasLimit, 2)
	if _, err := e.verifyInboundPQSidecar(staleEpoch); !errors.Is(err, antimev.ErrPQEpochRotation) || errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("stale epoch expected soft ErrPQEpochRotation, got %v", err)
	}

	// 6. Insufficient funds, blacklisted sender, and low nonce are soft rejections.
	poorPkt := makeSignedPacket(poorKey, poorAddr, currentRound, antimev.MinEncryptedGasLimit, 0)
	if _, err := e.verifyInboundPQSidecar(poorPkt); !errors.Is(err, errPQInsufficientFunds) || errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("poor sender expected soft errPQInsufficientFunds, got %v", err)
	}
	blPkt := makeSignedPacket(blacklistedKey, blacklistedAddr, currentRound, antimev.MinEncryptedGasLimit, 0)
	if _, err := e.verifyInboundPQSidecar(blPkt); !errors.Is(err, errPQSenderBlacklisted) || errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("blacklisted sender expected soft errPQSenderBlacklisted, got %v", err)
	}
	lowNonce := makeSignedPacket(fundedKey, fundedAddr, currentRound, antimev.MinEncryptedGasLimit, 1)
	if _, err := e.verifyInboundPQSidecar(lowNonce); !errors.Is(err, errPQNonceTooLow) || errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("low nonce expected soft errPQNonceTooLow, got %v", err)
	}

	// 7. Signed but tampered MPCitH proof triggers errPQPeerMisbehavior.
	badRaw := append([]byte(nil), validPkt.Raw...)
	badRaw[len(badRaw)-1] ^= 0xff
	badHash := antimev.ComputePQSidecarHash(badRaw)
	badRawSig, err := crypto.Sign(antimev.PQUploadAuthDigest(bc.Config().ChainID, currentRound, badHash).Bytes(), fundedKey)
	if err != nil {
		t.Fatalf("Sign(badRaw): %v", err)
	}
	tamperedPkt := &beaconproto.PendingPQSidecar{
		Epoch:   currentRound,
		Context: validPkt.Context,
		AuthSig: badRawSig,
		Raw:     badRaw,
	}
	if _, err := e.verifyInboundPQSidecar(tamperedPkt); !errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("tampered ZK proof expected errPQPeerMisbehavior, got %v", err)
	}

	// 8. Inactive NeoXPQAMEV fork is a soft rejection (NOT errPQPeerMisbehavior).
	bc.Config().NeoXPQAMEVBlock = big.NewInt(999)
	if _, err := e.verifyInboundPQSidecar(validPkt); !errors.Is(err, errPQAMEVNotActive) || errors.Is(err, errPQPeerMisbehavior) {
		t.Fatalf("inactive fork expected soft errPQAMEVNotActive, got %v", err)
	}
}

func TestUploadPQEnvelopeRateLimitAndTOCTOU(t *testing.T) {
	var seed [pqtpke.MasterSeedSize]byte
	seed[0] = 0x22
	pk, _ := pqtpke.DeriveKeypair(seed)
	committee, err := pqtpke.NewCommitteePublicKey(1, []pqtpke.NodePublicKey{{ID: 1, KEMPK: pqtpke.PackPublicKey(pk)}})
	if err != nil {
		t.Fatalf("NewCommitteePublicKey: %v", err)
	}

	userKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	userAddr := crypto.PubkeyToAddress(userKey.PublicKey)

	const currentRound = uint32(2)
	zeroTime := uint64(0)
	cfg := *params.TestChainConfig
	cfg.ShanghaiTime = &zeroTime
	cfg.NeoXDKGBlock = big.NewInt(0)
	cfg.NeoXAMEVBlock = big.NewInt(0)
	cfg.NeoXPQAMEVBlock = big.NewInt(0)

	gspec := &core.Genesis{
		Config: &cfg,
		Alloc: types.GenesisAlloc{
			userAddr: {Balance: new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether))},
			systemcontracts.KeyManagementProxyHash: {
				Balance: big.NewInt(0),
				Storage: map[common.Hash]common.Hash{
					{}: common.BigToHash(big.NewInt(int64(currentRound))),
				},
			},
			systemcontracts.PolicyProxyHash: {
				Balance: big.NewInt(0),
				Storage: map[common.Hash]common.Hash{
					systemcontracts.GetBaseFeeStateHash():      common.BigToHash(big.NewInt(1_000_000_000)),
					systemcontracts.GetMinGasTipCapStateHash(): common.BigToHash(big.NewInt(1_000_000_000)),
					systemcontracts.GetEnvelopeFeeStateHash():  common.BigToHash(big.NewInt(1_000_000_000)),
				},
			},
		},
	}

	db := rawdb.NewMemoryDatabase()
	bc, err := core.NewBlockChain(db, gspec, ethash.NewFaker(), nil)
	if err != nil {
		t.Fatalf("NewBlockChain: %v", err)
	}
	defer bc.Stop()

	e := &Ethereum{blockchain: bc}
	e.beacon = beaconImpl.New(e, nopSyncDownloader{}, nil, common.Address{}, nil, nil, nil)
	defer e.beacon.Close()
	e.APIBackend = &EthAPIBackend{
		eth: e,
		pqCommitteeCache: map[uint32]*pqtpke.CommitteePublicKey{
			currentRound: committee,
		},
	}

	_, rawSidecar, sidecarHash, _, envCtx, err := antimev.PQEncryptTx(committee, currentRound, antimev.MinEncryptedGasLimit, userAddr, 0, []byte("inner"))
	if err != nil {
		t.Fatalf("PQEncryptTx: %v", err)
	}
	sig, err := crypto.Sign(antimev.PQUploadAuthDigest(bc.Config().ChainID, currentRound, sidecarHash).Bytes(), userKey)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	validArgs := antimev.UploadPQEnvelopeArgs{
		Epoch:       currentRound,
		GasLimit:    antimev.MinEncryptedGasLimit,
		InnerTxHash: common.Hash(envCtx.InnerTxHash),
		Sender:      userAddr,
		Nonce:       hexutil.Uint64(0),
		AuthSig:     sig,
		Sidecar:     rawSidecar,
	}

	// 1. Holding all per-account in-flight reservations blocks concurrent UploadPQEnvelope (no TOCTOU).
	releases := make([]func(), 0, antimev.DefaultPQSidecarMaxPerAccount)
	for i := 0; i < antimev.DefaultPQSidecarMaxPerAccount; i++ {
		rel, ok := e.beacon.ReservePQSidecarAccount(userAddr)
		if !ok {
			t.Fatalf("ReservePQSidecarAccount %d failed unexpectedly", i)
		}
		releases = append(releases, rel)
	}
	if _, err := e.APIBackend.UploadPQEnvelope(context.Background(), validArgs); !errors.Is(err, antimev.ErrPQSidecarAccountQuotaExceeded) {
		t.Fatalf("expected ErrPQSidecarAccountQuotaExceeded with full in-flight reservations, got %v", err)
	}
	for _, rel := range releases {
		rel()
	}

	// 2. Full global verification semaphore returns errPQUploadBusy immediately.
	e.APIBackend.pqVerifySemOnce.Do(func() {
		e.APIBackend.pqVerifySem = make(chan struct{}, 1)
	})
	e.APIBackend.pqVerifySem <- struct{}{}
	if _, err := e.APIBackend.UploadPQEnvelope(context.Background(), validArgs); !errors.Is(err, errPQUploadBusy) {
		t.Fatalf("expected errPQUploadBusy when semaphore full, got %v", err)
	}
	<-e.APIBackend.pqVerifySem

	// 3. Signed tampered proof fails verification and enforces failed-proof cooldown on retry.
	badRaw := append([]byte(nil), rawSidecar...)
	badRaw[len(badRaw)-1] ^= 0xff
	badHash := antimev.ComputePQSidecarHash(badRaw)
	badSig, err := crypto.Sign(antimev.PQUploadAuthDigest(bc.Config().ChainID, currentRound, badHash).Bytes(), userKey)
	if err != nil {
		t.Fatalf("Sign(badRaw): %v", err)
	}
	badArgs := validArgs
	badArgs.AuthSig = badSig
	badArgs.Sidecar = badRaw
	if _, err := e.APIBackend.UploadPQEnvelope(context.Background(), badArgs); err == nil {
		t.Fatal("expected tampered proof upload to fail")
	}
	if _, err := e.APIBackend.UploadPQEnvelope(context.Background(), validArgs); !errors.Is(err, errPQUploadCooldown) {
		t.Fatalf("expected errPQUploadCooldown immediately after failed proof, got %v", err)
	}
}
