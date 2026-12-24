// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IKeyManagement} from "./IKeyManagement.sol";

interface IKeyManagementV2 is IKeyManagement {
    event PQKemKeyRegistered(address indexed candidate, bytes pubkey);

    // register or update the ML-KEM-768 public key (1184 bytes) for PQ Anti-MEV
    function registerPQKemKey(
        address candidate,
        bytes calldata pubkey
    ) external;

    // get current ML-KEM-768 public key hash of candidate
    function pqKemKeyHashes(address addr) external view returns (bytes32);

    // get immutable 1184-byte ML-KEM-768 public key preimage by hash
    function pqKemByHash(bytes32 keyHash) external view returns (bytes memory);

    // get the address that first registered this ML-KEM-768 public key hash
    function pqKemOwners(bytes32 keyHash) external view returns (address);

    // get current ML-KEM-768 public key of candidate
    function pqKemPubkeys(address addr) external view returns (bytes memory);

    // reconstruct concatenated n * 1184-byte ML-KEM-768 committee bundle for round
    function getPQCommitteeBundle(
        uint round
    ) external view returns (bytes memory);

    // pack pending consensus PQ KEM key hashes and advance rounds without DKG
    function onPersistV3() external;
}
