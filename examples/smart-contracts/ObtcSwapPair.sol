// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// Minimal ERC-20 surface used by ACE runtime aliases (oBTC / other oAssets).
interface IERC20 {
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// Constant-product pair that holds **canonical ACE runtime ERC-20 aliases**.
///
/// `token0` / `token1` MUST be addresses from
/// `ace_n_vm::token_runtime::runtime_erc20_address_for_mint(...)` for oBTC
/// (and a quote oAsset). Balances in this contract are the *same* mint
/// balances the native AMM / BVM / SVM faces see — not a second wrapped BTC.
///
/// This is intentionally Uniswap-V2-shaped so Solidity DEX patterns can port
/// with near-zero changes while settling on ACE/oAsset liquidity.
contract ObtcSwapPair {
    IERC20 public immutable token0;
    IERC20 public immutable token1;

    uint112 private reserve0;
    uint112 private reserve1;
    uint32 private blockTimestampLast;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    uint256 public constant MINIMUM_LIQUIDITY = 1000;

    event Mint(address indexed sender, uint256 amount0, uint256 amount1);
    event Burn(address indexed sender, uint256 amount0, uint256 amount1, address indexed to);
    event Swap(
        address indexed sender,
        uint256 amount0In,
        uint256 amount1In,
        uint256 amount0Out,
        uint256 amount1Out,
        address indexed to
    );
    event Sync(uint112 reserve0, uint112 reserve1);

    constructor(address token0_, address token1_) {
        require(token0_ != token1_, "IDENTICAL");
        require(token0_ != address(0) && token1_ != address(0), "ZERO");
        // Sort so pair address / off-chain indexing is deterministic by token order.
        (token0, token1) = token0_ < token1_
            ? (IERC20(token0_), IERC20(token1_))
            : (IERC20(token1_), IERC20(token0_));
    }

    function getReserves()
        public
        view
        returns (uint112 _reserve0, uint112 _reserve1, uint32 _blockTimestampLast)
    {
        _reserve0 = reserve0;
        _reserve1 = reserve1;
        _blockTimestampLast = blockTimestampLast;
    }

    /// Caller must have transferred token0/token1 into this pair first
    /// (or use the router which does transferFrom).
    function mint(address to) external returns (uint256 liquidity) {
        (uint112 _reserve0, uint112 _reserve1,) = getReserves();
        uint256 balance0 = token0.balanceOf(address(this));
        uint256 balance1 = token1.balanceOf(address(this));
        uint256 amount0 = balance0 - _reserve0;
        uint256 amount1 = balance1 - _reserve1;

        if (totalSupply == 0) {
            liquidity = _sqrt(amount0 * amount1);
            require(liquidity > MINIMUM_LIQUIDITY, "INSUFFICIENT_LIQUIDITY_MINTED");
            // Permanently lock the minimum liquidity by minting to address(0) accounting.
            totalSupply += MINIMUM_LIQUIDITY;
            balanceOf[address(0)] += MINIMUM_LIQUIDITY;
            liquidity -= MINIMUM_LIQUIDITY;
        } else {
            uint256 liq0 = (amount0 * totalSupply) / _reserve0;
            uint256 liq1 = (amount1 * totalSupply) / _reserve1;
            liquidity = liq0 < liq1 ? liq0 : liq1;
            require(liquidity > 0, "INSUFFICIENT_LIQUIDITY_MINTED");
        }

        balanceOf[to] += liquidity;
        totalSupply += liquidity;
        _update(balance0, balance1);
        emit Mint(msg.sender, amount0, amount1);
    }

    function burn(address to) external returns (uint256 amount0, uint256 amount1) {
        uint256 liquidity = balanceOf[address(this)];
        uint256 balance0 = token0.balanceOf(address(this));
        uint256 balance1 = token1.balanceOf(address(this));
        amount0 = (liquidity * balance0) / totalSupply;
        amount1 = (liquidity * balance1) / totalSupply;
        require(amount0 > 0 && amount1 > 0, "INSUFFICIENT_LIQUIDITY_BURNED");

        balanceOf[address(this)] -= liquidity;
        totalSupply -= liquidity;

        require(token0.transfer(to, amount0), "TRANSFER0");
        require(token1.transfer(to, amount1), "TRANSFER1");

        balance0 = token0.balanceOf(address(this));
        balance1 = token1.balanceOf(address(this));
        _update(balance0, balance1);
        emit Burn(msg.sender, amount0, amount1, to);
    }

    /// Optimistic swap: send `amount*Out` then require input balances cover it (+0.3% fee).
    function swap(uint256 amount0Out, uint256 amount1Out, address to) external {
        require(amount0Out > 0 || amount1Out > 0, "INSUFFICIENT_OUTPUT");
        (uint112 _reserve0, uint112 _reserve1,) = getReserves();
        require(amount0Out < _reserve0 && amount1Out < _reserve1, "INSUFFICIENT_LIQUIDITY");
        require(to != address(token0) && to != address(token1), "INVALID_TO");

        if (amount0Out > 0) require(token0.transfer(to, amount0Out), "TRANSFER0");
        if (amount1Out > 0) require(token1.transfer(to, amount1Out), "TRANSFER1");

        uint256 balance0 = token0.balanceOf(address(this));
        uint256 balance1 = token1.balanceOf(address(this));

        uint256 amount0In = balance0 > uint256(_reserve0) - amount0Out
            ? balance0 - (uint256(_reserve0) - amount0Out)
            : 0;
        uint256 amount1In = balance1 > uint256(_reserve1) - amount1Out
            ? balance1 - (uint256(_reserve1) - amount1Out)
            : 0;
        require(amount0In > 0 || amount1In > 0, "INSUFFICIENT_INPUT");

        // x*y=k with 0.3% fee (Uniswap V2): adjusted balances must not decrease k.
        uint256 balance0Adjusted = balance0 * 1000 - amount0In * 3;
        uint256 balance1Adjusted = balance1 * 1000 - amount1In * 3;
        require(
            balance0Adjusted * balance1Adjusted >= uint256(_reserve0) * uint256(_reserve1) * 1000 ** 2,
            "K"
        );

        _update(balance0, balance1);
        emit Swap(msg.sender, amount0In, amount1In, amount0Out, amount1Out, to);
    }

    function sync() external {
        _update(token0.balanceOf(address(this)), token1.balanceOf(address(this)));
    }

    function _update(uint256 balance0, uint256 balance1) private {
        require(balance0 <= type(uint112).max && balance1 <= type(uint112).max, "OVERFLOW");
        reserve0 = uint112(balance0);
        reserve1 = uint112(balance1);
        blockTimestampLast = uint32(block.timestamp);
        emit Sync(reserve0, reserve1);
    }

    function _sqrt(uint256 y) private pure returns (uint256 z) {
        if (y > 3) {
            z = y;
            uint256 x = y / 2 + 1;
            while (x < z) {
                z = x;
                x = (y / x + x) / 2;
            }
        } else if (y != 0) {
            z = 1;
        }
    }
}

/// Thin router for ObtcSwapPair — port path for Solidity DEX frontends.
contract ObtcSwapRouter {
    function addLiquidity(
        address pair,
        address tokenA,
        address tokenB,
        uint256 amountADesired,
        uint256 amountBDesired,
        address to
    ) external returns (uint256 liquidity) {
        require(IERC20(tokenA).transferFrom(msg.sender, pair, amountADesired), "A");
        require(IERC20(tokenB).transferFrom(msg.sender, pair, amountBDesired), "B");
        liquidity = ObtcSwapPair(pair).mint(to);
    }

    function swapExactTokensForTokens(
        address pair,
        uint256 amountIn,
        uint256 amountOutMin,
        address tokenIn,
        address to
    ) external returns (uint256 amountOut) {
        ObtcSwapPair p = ObtcSwapPair(pair);
        (uint112 r0, uint112 r1,) = p.getReserves();
        address t0 = address(p.token0());
        bool inIs0 = tokenIn == t0;
        (uint256 reserveIn, uint256 reserveOut) = inIs0 ? (uint256(r0), uint256(r1)) : (uint256(r1), uint256(r0));
        amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
        require(amountOut >= amountOutMin, "SLIPPAGE");
        require(IERC20(tokenIn).transferFrom(msg.sender, pair, amountIn), "TRANSFER_IN");
        if (inIs0) {
            p.swap(0, amountOut, to);
        } else {
            p.swap(amountOut, 0, to);
        }
    }

    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut)
        public
        pure
        returns (uint256 amountOut)
    {
        require(amountIn > 0 && reserveIn > 0 && reserveOut > 0, "INSUFFICIENT");
        uint256 amountInWithFee = amountIn * 997;
        uint256 numerator = amountInWithFee * reserveOut;
        uint256 denominator = reserveIn * 1000 + amountInWithFee;
        amountOut = numerator / denominator;
    }
}
