// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @notice Calls a runtime ERC-20 from inside the EVM. Used by ace-n-vm tests.
contract RuntimeErc20Puller {
    function pull(address token, uint256 amount) external returns (uint256) {
        require(IERC20(token).transferFrom(msg.sender, address(this), amount), "transferFrom");
        return IERC20(token).balanceOf(address(this));
    }

    function pullAndRevert(address token, uint256 amount) external {
        require(IERC20(token).transferFrom(msg.sender, address(this), amount), "transferFrom");
        revert("undo");
    }
}
