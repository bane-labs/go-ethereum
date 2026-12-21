// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Errors} from "../libraries/Errors.sol";
import {BLS12381} from "../libraries/BLS12381.sol";
import {IGovernance} from "../interfaces/IGovernance.sol";
import {IKeyManagementV2} from "../interfaces/IKeyManagementV2.sol";
import {IZKDKGV0} from "../interfaces/IZKDKGV0.sol";
import {GovProxyUpgradeable} from "../base/GovProxyUpgradeable.sol";

// KeyManagementV2Privnet combines KeyManagementV0's non-ZK BLS DKG (ZK_VERSION = 0,
// requiring no Groth16 R1CS/PK files and supporting n=1, 4, 7) with KeyManagementV2's
// post-quantum ML-KEM-768 registration and onPersistV3 bundle packing for local privnet
// migration testing across NeoXPQAMEVTime.
contract KeyManagementV2Privnet is
    GovProxyUpgradeable,
    IKeyManagementV2,
    IZKDKGV0
{
    address public constant GOV = 0x1212000000000000000000000000000000000001;
    address public constant SYS_CALL =
        0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    enum Period {
        Recover,
        Share
    }
    uint public constant ZK_VERSION = 0;
    uint public constant PQ_KEM_PK_SIZE = 1184;
    uint public constant PQ_KEM_MODULUS = 3329;
    uint public constant PQ_KEM_POLY_BYTES = 1152;

    // --- Storage slots inherited verbatim from KeyManagementV0/V1 (DO NOT REORDER) ---

    uint public roundNumber;
    mapping(uint => uint) public roundNumberOfEpochs;
    mapping(address => bytes) public messagePubkeys;
    mapping(uint => mapping(uint => bytes[])) public reshareMsgs;
    mapping(uint => mapping(uint => bytes[])) public shareMsgs;
    mapping(uint => mapping(uint => mapping(uint => bytes))) public recoverMsgs;
    mapping(uint => mapping(uint => bytes)) public rpvsses;
    mapping(uint => mapping(uint => bytes)) public spvsses;
    mapping(uint => mapping(uint => bytes)) public sharedPubs;
    mapping(uint => bytes) public aggregatedCommitments;
    // Reserved slot 10 matching KeyManagementV1/V2's isPubHashUsed layout.
    mapping(bytes32 => bool) public isPubHashUsed;

    // --- Storage slots appended in KeyManagementV2 ---

    mapping(address => bytes32) public pqKemKeyHashes;
    mapping(bytes32 => bytes) public pqKemByHash;

    function pqKemPubkeys(address addr) external view returns (bytes memory) {
        bytes32 h = pqKemKeyHashes[addr];
        if (h == bytes32(0)) {
            return new bytes(0);
        }
        return pqKemByHash[h];
    }

    function getPQCommitteeBundle(
        uint round
    ) external view returns (bytes memory) {
        bytes memory hashes = aggregatedCommitments[round];
        if (hashes.length == 0 || hashes.length % 32 != 0) {
            return new bytes(0);
        }
        uint n = hashes.length / 32;
        bytes memory packed = new bytes(n * PQ_KEM_PK_SIZE);
        for (uint i = 0; i < n; i++) {
            bytes32 h;
            uint srcOff = 32 + i * 32;
            assembly {
                h := mload(add(hashes, srcOff))
            }
            bytes memory pk = pqKemByHash[h];
            if (pk.length != PQ_KEM_PK_SIZE) {
                return new bytes(0);
            }
            uint dstOff = i * PQ_KEM_PK_SIZE;
            assembly {
                mcopy(add(add(packed, 32), dstOff), add(pk, 32), 1184)
            }
        }
        return packed;
    }

    function registerMessageKey(
        address candidate,
        bytes calldata pubkey
    ) external {
        if (msg.sender != candidate && msg.sender != GOV)
            revert Errors.SideCallNotAllowed();
        if (tx.origin != candidate) revert Errors.OnlyEOA();
        if (pubkey.length != 65) revert Errors.InvalidMessageKey();
        messagePubkeys[candidate] = pubkey;
    }

    function registerPQKemKey(
        address candidate,
        bytes calldata pubkey
    ) external {
        if (msg.sender != candidate && msg.sender != GOV)
            revert Errors.SideCallNotAllowed();
        if (tx.origin != candidate) revert Errors.OnlyEOA();
        _verifyPQKemPubkey(pubkey);
        bytes32 keyHash = keccak256(pubkey);
        if (pqKemByHash[keyHash].length == 0) {
            pqKemByHash[keyHash] = pubkey;
        }
        pqKemKeyHashes[candidate] = keyHash;
        emit PQKemKeyRegistered(candidate, pubkey);
    }

    function _verifyPQKemPubkey(bytes calldata pubkey) internal pure {
        if (pubkey.length != PQ_KEM_PK_SIZE) revert Errors.InvalidPQKemKey();
        bool valid = true;
        assembly {
            let ptr := pubkey.offset
            let end := add(ptr, 1152)
            for {} lt(ptr, end) { ptr := add(ptr, 3) } {
                let word := shr(232, calldataload(ptr))
                let b0 := shr(16, word)
                let b1 := and(shr(8, word), 0xff)
                let b2 := and(word, 0xff)
                let c0 := or(b0, shl(8, and(b1, 0x0f)))
                let c1 := or(shr(4, b1), shl(4, b2))
                if or(iszero(lt(c0, 3329)), iszero(lt(c1, 3329))) {
                    valid := 0
                    break
                }
            }
        }
        if (!valid) revert Errors.InvalidPQKemKey();
    }

    function reshare(bytes calldata pvss, bytes[] calldata messages) external {
        _checkPeriodAllowed(Period.Share);
        uint index = indexOfResharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();
        if (
            keccak256(sharedPubs[round - 1][index]) !=
            keccak256(pvss[:BLS12381.G1_SIZE])
        ) revert Errors.InvalidPVSS();

        _verifyPVSS(n, t, pvss);
        rpvsses[round][index] = pvss;
        reshareMsgs[round][index] = messages;

        emit Reshare(round, index, msg.sender);
    }

    function share(bytes calldata pvss, bytes[] calldata messages) external {
        _checkPeriodAllowed(Period.Share);
        uint index = indexOfSharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        _verifyPVSS(n, t, pvss);
        spvsses[round][index] = pvss;

        sharedPubs[round][index] = pvss[:BLS12381.G1_SIZE];
        shareMsgs[round][index] = messages;

        emit Share(round, index, msg.sender);
    }

    function recover(uint[] calldata idxs, bytes[] calldata messages) external {
        _checkPeriodAllowed(Period.Recover);
        uint index = indexOfResharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();
        for (uint i = 0; i < idxs.length; i++) {
            if (idxs[i] > n || idxs[i] == 0) revert Errors.IndexOutOfRange();
            if (reshareMsgs[round][idxs[i]].length > 0)
                revert Errors.NoNeedForRecover();
            recoverMsgs[round][index][idxs[i] - 1] = messages[i];
        }

        emit Recover(round, index, msg.sender);
    }

    function reshareRecovered(
        bytes calldata pvss,
        bytes[] calldata messages
    ) external {
        _checkPeriodAllowed(Period.Recover);
        uint index = indexOfSharing(msg.sender);
        if (index < 1) revert Errors.NotShareMember();

        (uint n, uint t) = numberAndThreshold();
        if (pvss.length != (t + n + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE)
            revert Errors.InvalidPVSS();
        if (messages.length != n) revert Errors.InvalidMessageAmount();

        uint round = roundNumber + 1;
        if (round < 2) revert Errors.InvalidRoundNumber();
        if (
            keccak256(sharedPubs[round - 1][index]) !=
            keccak256(pvss[:BLS12381.G1_SIZE])
        ) revert Errors.InvalidPVSS();

        _verifyPVSS(n, t, pvss);
        rpvsses[round][index] = pvss;

        if (reshareMsgs[round][index].length > 0) revert Errors.MessageExists();
        reshareMsgs[round][index] = messages;

        emit Reshare(round, index, msg.sender);
    }

    function onPersistV2() external {
        if (msg.sender != SYS_CALL) revert Errors.SideCallNotAllowed();
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        if (block.number >= targetHeight) {
            if (aggregatedCommitments[roundNumber + 1].length > 0) {
                _recordAndSetToNewRound(targetHeight);
            } else {
                _dropAndSetToLatestRound(targetHeight);
            }
        }
        uint periodDuration = IGovernance(GOV).sharePeriodDuration();
        if (block.number >= targetHeight - periodDuration) {
            uint round = roundNumber + 1;
            if (aggregatedCommitments[round].length > 0) return;

            uint n = IGovernance(GOV).consensusSize();
            if (reshareMsgs[round][1].length < n && round > 1) return;
            if (shareMsgs[round][1].length < n) return;
            bytes memory output = sharedPubs[round][1];
            for (uint i = 2; i <= n; i++) {
                if (reshareMsgs[round][i].length < n && round > 1) return;
                if (shareMsgs[round][i].length < n) return;
                output = BLS12381.g1Add(output, sharedPubs[round][i]);
            }

            aggregatedCommitments[round] = output;
        }
    }

    function onPersistV3() external {
        if (msg.sender != SYS_CALL) revert Errors.SideCallNotAllowed();
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        uint n = IGovernance(GOV).consensusSize();

        if (block.number >= targetHeight) {
            uint nextRound = roundNumber + 1;
            _tryPackPQKeys(nextRound, IGovernance(GOV).getPendingConsensus(), n);
            if (_isPQRoundPacked(nextRound, n)) {
                _recordAndSetToNewRound(targetHeight);
            } else {
                _dropAndSetToLatestRound(targetHeight);
            }
            return;
        }

        if (roundNumber == 0 || !_isPQRoundPacked(roundNumber, n)) {
            uint nextRound = roundNumber + 1;
            _tryPackPQKeys(nextRound, IGovernance(GOV).getCurrentConsensus(), n);
            if (_isPQRoundPacked(nextRound, n)) {
                uint epochStart = IGovernance(GOV).currentEpochStartHeight();
                roundNumberOfEpochs[epochStart] = nextRound;
                roundNumber = nextRound;
            }
        }
    }

    function _isPQRoundPacked(uint round, uint n) internal view returns (bool) {
        if (n == 0) {
            return false;
        }
        bytes memory raw = aggregatedCommitments[round];
        if (raw.length != n * 32) {
            return false;
        }
        bytes32 firstHash;
        assembly {
            firstHash := mload(add(raw, 32))
        }
        return pqKemByHash[firstHash].length == PQ_KEM_PK_SIZE;
    }

    function _tryPackPQKeys(
        uint round,
        address[] memory consensus,
        uint n
    ) internal {
        if (consensus.length != n || n == 0) {
            return;
        }
        bytes memory packedHashes = new bytes(n * 32);
        for (uint i = 0; i < n; i++) {
            bytes32 keyHash = pqKemKeyHashes[consensus[i]];
            if (keyHash == bytes32(0)) {
                return;
            }
            uint dstOff = 32 + i * 32;
            assembly {
                mstore(add(packedHashes, dstOff), keyHash)
            }
        }
        aggregatedCommitments[round] = packedHashes;
    }

    function isRoundNumberIncreased(
        uint epochHeight,
        uint lastEpochHeight
    ) external view returns (bool) {
        return
            roundNumberOfEpochs[epochHeight] >
            roundNumberOfEpochs[lastEpochHeight];
    }

    function _verifyPVSS(uint n, uint t, bytes calldata pvss) internal view {
        _verifyR(t, pvss);
        _verifyBigf(n, t, pvss);
    }

    function _verifyR(uint t, bytes calldata pvss) internal view {
        bytes memory input = new bytes(
            2 * (BLS12381.G1_SIZE + BLS12381.G2_SIZE)
        );
        bytes memory g1One = BLS12381.g1One();
        bytes memory g2One = BLS12381.g2One();
        assembly {
            calldatacopy(add(input, 32), add(pvss.offset, mul(t, 128)), 128)
            mcopy(add(input, 160), add(g2One, 32), 256)
            mcopy(add(input, 416), add(g1One, 32), 128)
            calldatacopy(
                add(input, 544),
                add(add(pvss.offset, 128), mul(t, 128)),
                256
            )
        }
        if (!BLS12381.checkPairing(input)) revert Errors.InvalidPVSS();
    }

    function _verifyBigf(uint n, uint t, bytes calldata pvss) internal view {
        uint bigfiOffset = (t + 1) * BLS12381.G1_SIZE + BLS12381.G2_SIZE;
        for (uint i = 0; i < n; i++) {
            bytes memory bigfi = pvss[(t - 1) * BLS12381.G1_SIZE:t *
                BLS12381.G1_SIZE];
            for (uint j = 1; j < t; j++) {
                bigfi = BLS12381.g1Mul(bigfi, i + 1);
                bigfi = BLS12381.g1Add(
                    bigfi,
                    pvss[(t - j - 1) * BLS12381.G1_SIZE:(t - j) *
                        BLS12381.G1_SIZE]
                );
            }
            if (
                keccak256(bigfi) !=
                keccak256(pvss[bigfiOffset:bigfiOffset + BLS12381.G1_SIZE])
            ) revert Errors.InvalidPVSS();
            bigfiOffset += BLS12381.G1_SIZE;
        }
    }

    function numberAndThreshold() public view returns (uint, uint) {
        uint n = IGovernance(GOV).consensusSize();
        return (n, n - (n - 1) / 3);
    }

    function indexOfSharing(address addr) public view returns (uint) {
        address[] memory pendingConsensus = IGovernance(GOV)
            .getPendingConsensus();
        for (uint i = 0; i < pendingConsensus.length; i++) {
            if (pendingConsensus[i] == addr) {
                return i + 1;
            }
        }
        return 0;
    }

    function indexOfResharing(address addr) public view returns (uint) {
        address[] memory currentConsensus = IGovernance(GOV)
            .getCurrentConsensus();
        for (uint i = 0; i < currentConsensus.length; i++) {
            if (currentConsensus[i] == addr) {
                return i + 1;
            }
        }
        return 0;
    }

    function indexCurrentNeedRecovering()
        external
        view
        returns (uint[] memory)
    {
        _checkPeriodAllowed(Period.Recover);

        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        uint[] memory idxs;
        if (round < 2) return idxs;
        for (uint i = 1; i <= n; i++) {
            if (reshareMsgs[round][i].length == 0) {
                assembly {
                    mstore(idxs, add(mload(idxs), 1))
                    mstore(0x40, add(mload(0x40), 0x20))
                }
                idxs[idxs.length - 1] = i;
            }
        }
        return idxs;
    }

    function isShareReady() external view returns (bool) {
        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        for (uint i = 1; i <= n; i++) {
            if (shareMsgs[round][i].length < n) {
                return false;
            }
        }
        return true;
    }

    function _checkPeriodAllowed(Period period) internal view {
        uint targetHeight = IGovernance(GOV).nextEpochStartHeight();
        uint periodDuration = IGovernance(GOV).sharePeriodDuration();
        if (block.number < targetHeight - (uint(period) + 1) * periodDuration)
            revert Errors.PeriodNotStarted();
        if (block.number >= targetHeight - uint(period) * periodDuration)
            revert Errors.PeriodEnded();
    }

    function _recordAndSetToNewRound(uint targetHeight) internal {
        uint round = roundNumber + 1;
        roundNumberOfEpochs[targetHeight] = round;
        roundNumber = round;
    }

    function _dropAndSetToLatestRound(uint targetHeight) internal {
        uint n = IGovernance(GOV).consensusSize();
        uint round = roundNumber + 1;
        for (uint i = 1; i <= n; i++) {
            delete rpvsses[round][i];
            delete reshareMsgs[round][i];
            delete spvsses[round][i];
            delete shareMsgs[round][i];
            for (uint j = 1; j <= n; j++) {
                delete recoverMsgs[round][i][j];
            }
        }
        roundNumberOfEpochs[targetHeight] = roundNumber;
    }

    function getShareMsgs(
        uint round,
        uint index
    ) external view override returns (bytes[] memory) {
        return shareMsgs[round][index];
    }

    function getReshareMsgs(
        uint round,
        uint index
    ) external view override returns (bytes[] memory) {
        return reshareMsgs[round][index];
    }
}
