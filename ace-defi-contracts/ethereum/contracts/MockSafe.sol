// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// Test double for the owner and threshold getters of a Safe, used to exercise the deploy script's governor check.
contract MockSafe {
    address[] private owners;
    uint256 private threshold;

    constructor(address[] memory _owners, uint256 _threshold) {
        owners = _owners;
        threshold = _threshold;
    }

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function getThreshold() external view returns (uint256) {
        return threshold;
    }
}
