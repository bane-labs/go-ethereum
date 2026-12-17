// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IGovernance} from "../interfaces/IGovernance.sol";
import {IKeyManagementV2} from "../interfaces/IKeyManagementV2.sol";

contract MockSysCall {
    function call_onPersist(IGovernance governanceAddr) public {
        governanceAddr.onPersist();
    }

    function call_onPersistV2(IGovernance governanceAddr) public {
        governanceAddr.onPersistV2();
    }

    function call_km_onPersistV3(IKeyManagementV2 kmAddr) public {
        kmAddr.onPersistV3();
    }
}
