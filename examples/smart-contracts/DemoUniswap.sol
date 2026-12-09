// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// Redeployed after a testnet wipe. The Portal page only needs bytecode plus
/// the view calls it already makes: code size, allPairsLength, getPair,
/// getReserves, totalSupply, symbol, and getAmountsOut.
contract HelloStorage {
    uint256 private value;

    function set(uint256 newValue) external {
        value = newValue;
    }

    function get() external view returns (uint256) {
        return value;
    }
}

contract WETH9 {
    string public name = "Wrapped Ether";
    string public symbol = "WETH";
    uint8 public decimals = 18;
}

library DemoErc20 {
    struct Store {
        mapping(address => uint256) balanceOf;
        mapping(address => mapping(address => uint256)) allowance;
        bool funded;
    }

    function fundPair(Store storage s, address pair) internal {
        require(!s.funded, "funded");
        s.funded = true;
        s.balanceOf[pair] += 10_000 ether;
    }

    function faucet(Store storage s) internal {
        require(s.balanceOf[msg.sender] == 0, "have tokens");
        s.balanceOf[msg.sender] = 1_000 ether;
    }

    function approve(Store storage s, address spender, uint256 amount) internal {
        s.allowance[msg.sender][spender] = amount;
    }

    function transfer(Store storage s, address to, uint256 amount) internal {
        move(s, msg.sender, to, amount);
    }

    function transferFrom(Store storage s, address from, address to, uint256 amount) internal {
        uint256 allowed = s.allowance[from][msg.sender];
        if (allowed != type(uint256).max) s.allowance[from][msg.sender] = allowed - amount;
        move(s, from, to, amount);
    }

    function move(Store storage s, address from, address to, uint256 amount) internal {
        s.balanceOf[from] -= amount;
        s.balanceOf[to] += amount;
    }
}

contract TTA {
    using DemoErc20 for DemoErc20.Store;
    DemoErc20.Store private s;

    function symbol() external pure returns (string memory) {
        return "TTA";
    }

    function balanceOf(address account) external view returns (uint256) {
        return s.balanceOf[account];
    }

    function fundPair(address pair) external {
        s.fundPair(pair);
    }

    function faucet() external {
        s.faucet();
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        s.approve(spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        s.transfer(to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        s.transferFrom(from, to, amount);
        return true;
    }
}

contract TTB {
    using DemoErc20 for DemoErc20.Store;
    DemoErc20.Store private s;

    function symbol() external pure returns (string memory) {
        return "TTB";
    }

    function balanceOf(address account) external view returns (uint256) {
        return s.balanceOf[account];
    }

    function fundPair(address pair) external {
        s.fundPair(pair);
    }

    function faucet() external {
        s.faucet();
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        s.approve(spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        s.transfer(to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        s.transferFrom(from, to, amount);
        return true;
    }
}

contract DemoPair {
    address public token0;
    address public token1;
    uint112 public reserve0;
    uint112 public reserve1;
    address public router;

    constructor(address a, address b) {
        (token0, token1) = a < b ? (a, b) : (b, a);
        reserve0 = 10_000 ether;
        reserve1 = 10_000 ether;
    }

    function setRouter(address router_) external {
        require(router == address(0), "router");
        router = router_;
    }

    function getReserves() external view returns (uint112, uint112, uint32) {
        return (reserve0, reserve1, 0);
    }

    function totalSupply() external pure returns (uint256) {
        return 10_000 ether;
    }

    function setReserves(uint112 r0, uint112 r1) external {
        require(msg.sender == router, "router");
        reserve0 = r0;
        reserve1 = r1;
    }
}

contract DemoFactory {
    address public pair;

    constructor(address pair_) {
        pair = pair_;
    }

    function allPairsLength() external pure returns (uint256) {
        return 1;
    }

    function getPair(address, address) external view returns (address) {
        return pair;
    }
}

contract DemoRouter {
    address public pair;
    address public tokenA;
    address public tokenB;

    constructor(address pair_, address tokenA_, address tokenB_) {
        pair = pair_;
        tokenA = tokenA_;
        tokenB = tokenB_;
    }

    function getAmountsOut(uint256 amountIn, address[] calldata path)
        external
        view
        returns (uint256[] memory amounts)
    {
        require(path.length == 2, "path");
        (uint256 reserveIn, uint256 reserveOut) = reservesFor(path[0]);
        amounts = new uint256[](2);
        amounts[0] = amountIn;
        amounts[1] = quote(amountIn, reserveIn, reserveOut);
    }

    /// Pull `path[0]` from the caller, pay `path[1]` from the pair, and write the new reserves.
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to
    ) external returns (uint256[] memory amounts) {
        require(path.length == 2, "path");
        require(path[0] == tokenA && path[1] == tokenB || path[0] == tokenB && path[1] == tokenA, "path");
        amounts = this.getAmountsOut(amountIn, path);
        require(amounts[1] >= amountOutMin, "slippage");
        address recipient = to == address(0) ? msg.sender : to;
        TTA(path[0]).transferFrom(msg.sender, address(this), amountIn);
        TTA(path[1]).transfer(recipient, amounts[1]);
        (uint112 r0, uint112 r1,) = DemoPair(pair).getReserves();
        address t0 = DemoPair(pair).token0();
        if (path[0] == t0) {
            DemoPair(pair).setReserves(uint112(uint256(r0) + amountIn), uint112(uint256(r1) - amounts[1]));
        } else {
            DemoPair(pair).setReserves(uint112(uint256(r0) - amounts[1]), uint112(uint256(r1) + amountIn));
        }
    }

    function reservesFor(address tokenIn) internal view returns (uint256 reserveIn, uint256 reserveOut) {
        (uint112 r0, uint112 r1,) = DemoPair(pair).getReserves();
        if (tokenIn == DemoPair(pair).token0()) return (r0, r1);
        return (r1, r0);
    }

    function quote(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) internal pure returns (uint256) {
        uint256 amountInWithFee = amountIn * 997;
        return (amountInWithFee * reserveOut) / (reserveIn * 1000 + amountInWithFee);
    }
}
