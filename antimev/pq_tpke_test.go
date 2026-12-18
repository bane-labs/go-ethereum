package antimev

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/systemcontracts"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/stretchr/testify/require"
)

func TestPQKeyStoreStandaloneLifecycle(t *testing.T) {
	dir := t.TempDir()
	ksPath := filepath.Join(dir, "pq-antimev-keystore")

	ks := NewPQKeyStore(ksPath)
	require.False(t, ks.IsLoaded())
	require.NoError(t, ks.Init("pass123"))
	require.True(t, ks.IsLoaded())

	pk1, err := ks.PQKemPubKey()
	require.NoError(t, err)
	require.Len(t, pk1, pqtpke.KEMPublicKeySize)
	h1, err := ks.PQKemPubKeyHash()
	require.NoError(t, err)
	require.NoError(t, ks.Persist())

	// Wrong password fails with ErrKeystoreDecryption.
	ksWrong := NewPQKeyStore(ksPath)
	require.ErrorIs(t, ksWrong.Load("wrong-pass"), ErrKeystoreDecryption)
	require.False(t, ksWrong.IsLoaded())

	// Correct password restores exact ML-KEM-768 public key and hash.
	ks2 := NewPQKeyStore(ksPath)
	require.NoError(t, ks2.Load("pass123"))
	require.True(t, ks2.IsLoaded())
	pk2, err := ks2.PQKemPubKey()
	require.NoError(t, err)
	require.Equal(t, pk1, pk2)
	h2, err := ks2.PQKemPubKeyHash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	// Password rotation preserves the same ML-KEM-768 keypair.
	ks2.UpdatePassword("newpass456")
	require.NoError(t, ks2.Persist())
	ks3 := NewPQKeyStore(ksPath)
	require.NoError(t, ks3.Load("newpass456"))
	pk3, err := ks3.PQKemPubKey()
	require.NoError(t, err)
	require.Equal(t, pk1, pk3)
}

func TestPQEnvelopeEndToEndAndSidecarPool(t *testing.T) {
	dir := t.TempDir()
	kss := make([]*PQKeyStore, size)
	bundle := make([]byte, 0, size*pqtpke.KEMPublicKeySize)

	for i := 0; i < size; i++ {
		ks := NewPQKeyStore(filepath.Join(dir, "pq-ks"+string(rune('0'+i))))
		require.NoError(t, ks.Init(accounts[i].pwd))
		pk, err := ks.PQKemPubKey()
		require.NoError(t, err)
		bundle = append(bundle, pk...)
		kss[i] = ks
	}
	require.Len(t, bundle, size*pqtpke.KEMPublicKeySize)

	committee, err := PQCommitteeFromBundle(bundle)
	require.NoError(t, err)
	require.Equal(t, threshold, committee.Threshold)
	require.Equal(t, size, committee.Total)

	// Build a sample inner transaction and encrypt it.
	innerTx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   big.NewInt(1),
		Nonce:     7,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       21000,
		To:        &accounts[1].addr,
		Value:     big.NewInt(100),
	})
	rawInner, err := innerTx.MarshalBinary()
	require.NoError(t, err)

	sender := accounts[7].addr
	epoch := uint32(12)
	gasLimit := uint32(50000)
	nonce := uint64(42)

	env, rawSidecar, envHash, txData, ctx, err := PQEncryptTx(committee, epoch, gasLimit, sender, nonce, rawInner)
	require.NoError(t, err)
	require.Len(t, txData, EnvelopeV2DataLen)
	require.True(t, IsEnvelopeV2Data(txData))
	require.True(t, IsEnvelopeData(txData))
	require.False(t, IsEnvelopeV1Data(txData))
	require.Equal(t, EnvelopeVersionV2, EnvelopeDataVersion(txData))

	hdr, err := DecodeEnvelopeV2Header(txData)
	require.NoError(t, err)
	require.Equal(t, epoch, hdr.Epoch)
	require.Equal(t, gasLimit, hdr.GasLimit)
	require.Equal(t, gasLimit, GetEncryptedGas(txData))
	require.Equal(t, envHash, hdr.SidecarHash)

	// Construct outer 76-byte Type 2 transaction targeting GovRewardProxy.
	outerTx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   big.NewInt(1),
		Nonce:     nonce,
		GasTipCap: big.NewInt(1_000_000_000),
		GasFeeCap: big.NewInt(2_000_000_000),
		Gas:       uint64(gasLimit) + 25000,
		To:        &systemcontracts.GovernanceRewardProxyHash,
		Value:     big.NewInt(0),
		Data:      txData,
	})
	require.True(t, IsEnvelope(outerTx))
	require.True(t, IsEnvelopeV2(outerTx))
	require.False(t, IsEnvelopeV1(outerTx))
	require.Equal(t, EnvelopeVersionV2, EnvelopeVersionOf(outerTx))
	require.Equal(t, innerTx.Hash(), GetEncryptedHash(outerTx))

	extractedCtx, err := BuildPQEnvelopeContextFromTx(outerTx, sender)
	require.NoError(t, err)
	require.Equal(t, ctx, extractedCtx)

	// Verify sidecar and cache it in PQSidecarPool.
	parsedEnv, cache, verifiedHash, err := PQVerifySidecar(committee, rawSidecar, extractedCtx)
	require.NoError(t, err)
	require.Equal(t, envHash, verifiedHash)

	pool := NewPQSidecarPool(16, 2, time.Minute)
	require.True(t, pool.CanAcceptAccount(sender))
	require.NoError(t, pool.Add(&PQSidecarEntry{
		Hash:     verifiedHash,
		Epoch:    epoch,
		Sender:   sender,
		Context:  extractedCtx,
		Raw:      rawSidecar,
		Envelope: parsedEnv,
		Cache:    cache,
	}))
	require.True(t, pool.Has(verifiedHash))
	require.Equal(t, 1, pool.AccountCount(sender))

	// Enforce per-account quota (maxPerAccount = 2).
	h2 := common.HexToHash("0x02")
	h3 := common.HexToHash("0x03")
	require.NoError(t, pool.Add(&PQSidecarEntry{Hash: h2, Sender: sender, Raw: []byte{1}, Envelope: env}))
	require.False(t, pool.CanAcceptAccount(sender))
	require.ErrorIs(t, pool.Add(&PQSidecarEntry{Hash: h3, Sender: sender, Raw: []byte{1}, Envelope: env}), ErrPQSidecarAccountQuotaExceeded)

	// Removing frees quota.
	pool.Remove(h2)
	require.True(t, pool.CanAcceptAccount(sender))

	// 5 of 7 committee members produce decryption shares and aggregate using cache.
	shares := make([]pqtpke.VerifiableDecryptionShare, 0, threshold)
	for i := 0; i < threshold; i++ {
		share, err := kss[i].PQDecryptShare(i+1, committee, parsedEnv)
		require.NoError(t, err)
		shares = append(shares, *share)
	}
	recovered, rejected, err := PQAggregateAndDecrypt(committee, parsedEnv, cache, extractedCtx, shares)
	require.NoError(t, err)
	require.Empty(t, rejected)
	require.True(t, bytes.Equal(rawInner, recovered))

	// Test TTL expiry.
	now := time.Now()
	pool.now = func() time.Time { return now.Add(2 * time.Minute) }
	_, ok := pool.Get(verifiedHash)
	require.False(t, ok)
	require.Equal(t, 0, pool.Len())
}
