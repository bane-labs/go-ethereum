package pqtpke

import (
	"errors"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func setupCommittee(t *testing.T) ([]*mlkem768.PrivateKey, *CommitteePublicKey) {
	t.Helper()
	sks := make([]*mlkem768.PrivateKey, DefaultTotal)
	pubs := make([]NodePublicKey, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		var seed [MasterSeedSize]byte
		seed[0] = byte(i + 1)
		seed[1] = 0x42
		pk, sk := DeriveKeypair(seed)
		sks[i] = sk
		pubs[i] = NodePublicKey{ID: i + 1, KEMPK: PackPublicKey(pk)}
	}
	committee, err := NewCommitteePublicKey(DefaultThreshold, pubs)
	if err != nil {
		t.Fatalf("NewCommitteePublicKey: %v", err)
	}
	return sks, committee
}

func sampleContext() EnvelopeContext {
	return EnvelopeContext{
		Epoch:       3,
		GasLimit:    21000,
		InnerTxHash: [32]byte{0x10, 0x20, 0x30, 0x40},
		Sender:      [20]byte{0xde, 0xad, 0xbe, 0xef},
		TxNonce:     7,
	}
}

func TestShamirAll5Of7Subsets(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	shares, err := SplitShamir(secret, DefaultThreshold, DefaultTotal)
	if err != nil {
		t.Fatalf("SplitShamir: %v", err)
	}
	if _, err := CombineShamir(shares[:4], DefaultThreshold); err == nil {
		t.Fatal("expected error with only 4 shares")
	}
	count := 0
	for a := 0; a < 7; a++ {
		for b := a + 1; b < 7; b++ {
			for c := b + 1; c < 7; c++ {
				for d := c + 1; d < 7; d++ {
					for e := d + 1; e < 7; e++ {
						sub := []Share{shares[a], shares[b], shares[c], shares[d], shares[e]}
						got, err := CombineShamir(sub, DefaultThreshold)
						if err != nil {
							t.Fatalf("CombineShamir failed: %v", err)
						}
						if string(got) != string(secret) {
							t.Fatalf("mismatch: got %x, want %x", got, secret)
						}
						count++
					}
				}
			}
		}
	}
	if count != 21 {
		t.Fatalf("expected 21 subsets, got %d", count)
	}
}

func TestMPCitHVE_FullLifecycleAndAntiReplay(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()
	plaintext := []byte("Neo X PQ Anti-MEV transaction payload")

	bundle := committee.PackKEMBundle()
	if len(bundle) != DefaultTotal*KEMPublicKeySize {
		t.Fatalf("unexpected bundle size: %d", len(bundle))
	}
	rebuilt, err := CommitteePublicKeyFromKEMBundle(committee.Threshold, bundle)
	if err != nil {
		t.Fatalf("CommitteePublicKeyFromKEMBundle: %v", err)
	}
	if rebuilt.KEMCommitteeID() != committee.KEMCommitteeID() {
		t.Fatal("KEMCommitteeID mismatch")
	}

	env, nonce, ciphertext, err := EncryptVerifiable(rebuilt, txCtx, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}
	raw, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	decoded, err := UnmarshalVerifiableEnvelope(raw, rebuilt.Threshold, rebuilt.Total)
	if err != nil {
		t.Fatalf("UnmarshalVerifiableEnvelope: %v", err)
	}

	cache, err := VerifyEnvelopeProof(rebuilt, txCtx, decoded)
	if err != nil {
		t.Fatalf("VerifyEnvelopeProof: %v", err)
	}

	// Context replay must fail immediately.
	wrongCtx := txCtx
	wrongCtx.Sender[0] ^= 0xff
	if _, err := VerifyEnvelopeProof(rebuilt, wrongCtx, decoded); err == nil {
		t.Fatal("expected rejection on mismatched sender")
	}

	// Tampered KEMCT must fail early-abort verification.
	badCT := *decoded
	badCT.RepProofs = decoded.RepProofs
	badCT.RepProofs[0].UnopenedPackages = append([]VerifiableNodePackage(nil), decoded.RepProofs[0].UnopenedPackages...)
	badCT.RepProofs[0].UnopenedPackages[1].KEMCT[0] ^= 0xff
	if _, err := VerifyEnvelopeProof(rebuilt, txCtx, &badCT); err == nil {
		t.Fatal("expected rejection on tampered KEMCT")
	}

	// Forged share from node 2 + 5 honest shares.
	forged, err := PartialDecryptVerifiable(sks[1], 2, rebuilt, txCtx, decoded)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable: %v", err)
	}
	for j := range forged.Shares {
		forged.Shares[j][0] ^= 0xaa
	}

	shares := []VerifiableDecryptionShare{*forged}
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := PartialDecryptVerifiable(sks[idx], idx+1, rebuilt, txCtx, decoded)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", idx+1, err)
		}
		payload := ds.MarshalSharePayload()
		ds2, err := UnmarshalSharePayload(ds.NodeID, payload[:])
		if err != nil {
			t.Fatalf("UnmarshalSharePayload: %v", err)
		}
		shares = append(shares, *ds2)
	}

	recovered, rejected, err := AggregateDecryptWithCache(rebuilt, txCtx, decoded, cache, nonce, ciphertext, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptWithCache: %v", err)
	}
	if len(rejected) != 1 || rejected[0] != 2 {
		t.Fatalf("expected node 2 rejected, got %v", rejected)
	}
	if string(recovered) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}

	// Tampered inline ciphertext must be rejected via CiphertextHash mismatch.
	badCipher := append([]byte(nil), ciphertext...)
	badCipher[0] ^= 0xff
	if _, _, err := AggregateDecryptWithCache(rebuilt, txCtx, decoded, cache, nonce, badCipher, shares); !errors.Is(err, ErrCiphertextHashMismatch) {
		t.Fatalf("expected ErrCiphertextHashMismatch, got %v", err)
	}
}

func TestMPCitHVE_SurvivesSingleRepGrinding(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()
	plaintext := []byte("grinding survival test")

	env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}

	var shares []VerifiableDecryptionShare
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := PartialDecryptVerifiable(sks[idx], idx+1, committee, txCtx, env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable: %v", err)
		}
		ds.Shares[0][0] ^= 0x01
		shares = append(shares, *ds)
	}

	recovered, rejected, err := AggregateDecryptVerifiable(committee, txCtx, env, nonce, ciphertext, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptVerifiable: %v", err)
	}
	if len(rejected) != 0 || string(recovered) != string(plaintext) {
		t.Fatalf("unexpected result: rejected=%v recovered=%q", rejected, recovered)
	}
}

func TestMPCitHVE_SingleAndFourCommittees(t *testing.T) {
	for _, n := range []int{1, 4} {
		threshold, err := ThresholdForSize(n)
		if err != nil {
			t.Fatalf("ThresholdForSize(%d): %v", n, err)
		}
		sks := make([]*mlkem768.PrivateKey, n)
		pubs := make([]NodePublicKey, n)
		for i := 0; i < n; i++ {
			var seed [MasterSeedSize]byte
			seed[0] = byte(100 + n*10 + i)
			pk, sk := DeriveKeypair(seed)
			sks[i] = sk
			pubs[i] = NodePublicKey{ID: i + 1, KEMPK: PackPublicKey(pk)}
		}
		committee, err := NewCommitteePublicKey(threshold, pubs)
		if err != nil {
			t.Fatalf("NewCommitteePublicKey(%d,%d): %v", threshold, n, err)
		}
		txCtx := sampleContext()
		plaintext := []byte("privnet committee test")
		env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, plaintext)
		if err != nil {
			t.Fatalf("n=%d EncryptVerifiable: %v", n, err)
		}
		raw, err := env.MarshalBinary()
		if err != nil {
			t.Fatalf("n=%d MarshalBinary: %v", n, err)
		}
		decoded, err := UnmarshalVerifiableEnvelope(raw, threshold, n)
		if err != nil {
			t.Fatalf("n=%d UnmarshalVerifiableEnvelope: %v", n, err)
		}
		cache, err := VerifyEnvelopeProof(committee, txCtx, decoded)
		if err != nil {
			t.Fatalf("n=%d VerifyEnvelopeProof: %v", n, err)
		}
		shares := make([]VerifiableDecryptionShare, 0, threshold)
		for i := 0; i < threshold; i++ {
			ds, err := PartialDecryptVerifiable(sks[i], i+1, committee, txCtx, decoded)
			if err != nil {
				t.Fatalf("n=%d PartialDecryptVerifiable: %v", n, err)
			}
			shares = append(shares, *ds)
		}
		recovered, rejected, err := AggregateDecryptWithCache(committee, txCtx, decoded, cache, nonce, ciphertext, shares)
		if err != nil || len(rejected) != 0 || string(recovered) != string(plaintext) {
			t.Fatalf("n=%d AggregateDecryptWithCache failed: err=%v rejected=%v got=%q", n, err, rejected, recovered)
		}
	}
}

func TestMPCitHVE_RejectsCCAKEMCTReplay(t *testing.T) {
	sks, committee := setupCommittee(t)
	aliceCtx := sampleContext()
	alicePlaintext := []byte("Alice secret swap")

	aliceEnv, _, _, err := EncryptVerifiable(committee, aliceCtx, alicePlaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable(alice): %v", err)
	}
	aliceShare, err := PartialDecryptVerifiable(sks[0], 1, committee, aliceCtx, aliceEnv)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable(alice): %v", err)
	}

	// Eve creates her own envelope under a different sender context and grafts
	// Alice's rep-0 UnopenedPackages into Eve's rep-0 (simulating a CCA oracle attack).
	eveCtx := aliceCtx
	eveCtx.Sender[0] ^= 0x01
	eveEnv, _, _, err := EncryptVerifiable(committee, eveCtx, []byte("Eve decoy tx"))
	if err != nil {
		t.Fatalf("EncryptVerifiable(eve): %v", err)
	}
	grafted := *eveEnv
	grafted.RepProofs = eveEnv.RepProofs
	grafted.RepProofs[0].HiddenParty = aliceEnv.RepProofs[0].HiddenParty
	grafted.RepProofs[0].UnopenedPackages = append([]VerifiableNodePackage(nil), aliceEnv.RepProofs[0].UnopenedPackages...)

	// Even if Eve somehow passed verification on rep 0, PartialDecryptVerifiable must
	// derive an independent context-bound mask and suppress the mismatched share via
	// the local Commit pre-check (zeroing rep 0 without aborting honest reps 1..27).
	eveShare, err := PartialDecryptVerifiable(sks[0], 1, committee, eveCtx, &grafted)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable(grafted): %v", err)
	}
	var zero [AESKeySize]byte
	if eveShare.Shares[0] != zero {
		t.Fatalf("expected zeroed share on CCA grafted rep 0, got %x", eveShare.Shares[0])
	}
	if eveShare.Shares[0] == aliceShare.Shares[0] {
		t.Fatal("CCA oracle leak: Eve received Alice's hidden share")
	}
	// Honest rep 1 must still decrypt normally and match its commitment.
	rep1 := &grafted.RepProofs[1]
	wantCom := computeMPCShareCommit(grafted.CommitteeID, eveCtx, grafted.CiphertextHash, 1, int(rep1.HiddenParty), 1, eveShare.Shares[1][:])
	if wantCom != rep1.UnopenedPackages[0].Commit {
		t.Fatal("expected honest rep 1 to remain intact")
	}
}
