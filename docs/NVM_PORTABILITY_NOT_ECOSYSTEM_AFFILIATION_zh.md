# N-VM 可移植性边界：方便开发者移植，不是接入对方生态

**地位：** 产品与工程原则（开发、审计、对外宣发均以此为准）

**读者：** 核心开发、审计方、合作伙伴、商务与市场

## 一句话

ACE 的多 VM，是为了让开发者把在其他生态写的合约/程序**几乎直接拿过来跑**；**不是**让 ACE 成为那些生态的一部分，**不是**继承对方的资产账本，**也不是**把应用流动性并入以太坊 / Solana / Tron / Aptos / Sui / Bitcoin 的结算网络。

链内经济价值只以 **ACE** 与 **canonical oAsset** 形式，落在 **共享状态树** 上结算。

## 意图对照

| 我们要 | 我们不要 |
| --- | --- |
| 熟悉的编程模型（Solidity、Solana 式 program、Tron 式流程、Move 资源） | 「以太坊 L2」「Solana app-chain」「Tron 兼容链」「Aptos 兼容」之类归属表述 |
| 降低开发者迁移应用逻辑的成本 | 每个 VM 各自一套 wrapped 余额、流动性碎片化 |
| 统一流动性表面（`oUSDT`、`oBTC`、ACE …） | 把源链 USDT/SOL/TRX/APT 当成协议内计价单位 |
| Native / EVM / SVM / TVM / BVM / Move 共享结算 | 各 VM 独立账本、用户还要在 ACE 内部跨 VM 再桥一次 |

## 「几乎可移植」指什么

**可移植：** 字节码或编程模型、工具习惯、应用逻辑写法。

**默认不可移植：** 外链 gas 代币、外链 Framework 标准库的兼容承诺、外链共识/最终性假设，以及把 ACE 当成对方 DeFi 图谱里的一员。

| 来源生态 | ACE 执行面 | 开发者可复用 | 不得默认假设 |
| --- | --- | --- | --- |
| Ethereum / Solidity | EVM | 合约逻辑、Solidity 工具习惯 | 原生 ETH、主网 ERC-20 身份、完整以太坊 L1 语义 |
| Solana | SVM | account/program 取向 | 原生 SOL、完整 Solana runtime / SPL 作为 ACE 账本 |
| Tron | TVM | Tron 式调用/流程 | 原生 TRX、TRC 作为 ACE 内独立账本 |
| Move（Aptos/Sui 风格） | Move / MVM | 资源与模块思维 | 官方 Aptos/Sui Framework 兼容 |
| Bitcoin | BVM + 桥/oBTC 路径 | 在已提供范围内的支付/UTXO 风格 | 外链 VM 直接操控 Bitcoin Script / 主链 UTXO |

## 资产铁律（不可妥协）

```text
外链资产
  -> 入金 / 校验后的 ingress
  -> canonical oAsset（或原生 ACE）
  -> 共享状态树
  <- EVM / SVM / TVM / Move / Native / …
```

- **入金** 可以引用 Ethereum、BSC、Bitcoin 等外部资产做储备映射。
- **协议内使用** 只有 ACE / oAsset，并跨 N-VM 共用，不为每个 VM 再 wrap 一层。
- **出金** 是 burn/托管 oAsset 后按外部映射释放——这是储备退出，不是「ACE 变成了那个生态」。

OMNILIQUID 说明外部价值如何变成 ACE 侧 canonical 流动性；本文界定：**绝不能把这件事误读成生态归属**。参见 `docs/OMNILIQUID_OASSET_LIQUIDITY.md`、`docs/NVM_SHARED_STATE_TREE.md`。

## 禁止表述（审计 / 宣发 / 合作材料）

不要发布或批准暗示以下含义的说法：

1. ACE 被 Ethereum / Solana / Tron / Aptos / Sui / Bitcoin 官方兼容、背书，或属于其子网 / L2 / app-chain。
2. ACE 上的 EVM/SVM/TVM/Move 余额等同于源链上的源资产。
3. 多 VM = 多账本（ACE 内再拆一套「像以太坊的钱」「像 Solana 的钱」）。
4. 路线图成功标准是「完整生态兼容」，而不是「有用的可移植性 + 统一的 ACE/oAsset 结算」。

推荐说法：

- 「在 ACE 上的 Solidity / Solana 风格 / Tron 风格 / Move 风格执行」
- 「面向 ACE 的开发者可移植性」
- 「在共享状态树上以 ACE 与 oAsset 结算」
- 「外链资产映射为 canonical oAsset；它们不是 ACE 的计价单位」

## 工程含义

做功能、SDK、RPC、预编译、natives 或文档时：

1. 优化目标是 **降低移植成本**，不是 **复刻另一条 L1**。
2. 代币与余额路径走 **token runtime / oAsset / ACE**，不要做按生态分裂的影子账本。
3. 缺外链 Framework API 视为方言差距，除非产品明确做 shim，否则不要当成「兼容性 bug」。
4. 依赖与许可证选择（例如 Move VM）服务于 **ACE 方言**，而非「官方 X 兼容」宣称。
5. 审计应检查注释、README、RPC 命名、错误文案是否过度暗示生态归属或资产等同。

## 相关文档

- `docs/NVM_SHARED_STATE_TREE.md` — 一套账本，多种执行模型
- `docs/OMNILIQUID_OASSET_LIQUIDITY.md` — canonical oAsset 与统一流动性
- `docs/ARCHITECTURE_OVERVIEW.md` — 架构地图
- `docs/SVM_SOLANA_LIGHT_DIALECT.md` — Solana 风格移植方言（ACE）
- `docs/plans/SOLANA_LIGHT_PORTABILITY_PLAN.md` — 扩 solana-light（应用逻辑可移植，非 Agave）
- English canonical: `docs/NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md`
