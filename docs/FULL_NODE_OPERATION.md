# Full Node Operation

This guide explains how the public full node image behaves after it starts.

## Image access

The image is `acechain/ace-node` on Docker Hub. Pulling needs no login. Pin the digest the operator publishes.
`pull.acechain.io/ace-node` serves the same image under the same digest.
A full node needs no ACE identity and no approval: it generates its own P2P key under `/data` on first start.

```bash
docker pull acechain/ace-node@sha256:<digest>
```

## Quick install

```bash
ACE_IMAGE='acechain/ace-node@sha256:<digest>' ./scripts/install-fullnode.sh
```

See also Portal `/status` (public) and `/dashboard` (operator wallet login).

## Default Mode

The public Docker image runs `ace-node` with:

- `validator: false`
- RPC bound to `0.0.0.0:18545` inside the container; publish it with `-p 127.0.0.1:18545:18545` to keep it local
- P2P bound to `0.0.0.0:31333`
- bootstrap peers: the three testnet validators by DNS name (`boot1`–`boot3.testnet.acechain.io`), pinned by peer ID (`/config/node.json`)
- testnet genesis from `/config/genesis.json`
- chain data stored under `/data`
- feature `stark` only, the same build as mainnet: **no** `faucet`, `devnet` or `soft-timings`

The node can sync, verify, relay blocks and transactions, and serve local JSON-RPC. It cannot vote or produce blocks.

CORS is empty by default. Testnet genesis and `node.json` start the private-note
pool closed (`private_note_controls.enabled=false`); it has since been opened on
chain, so admissions are open for soak on verifying builds (`ace_getPrivateNoteStatus`). Uninitialized controls stay
fail-closed; builds without a proof verifier refuse to start with the pool open.

After start, confirm the advertisement:

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getRpcCapabilities","params":[],"id":1}'
```

## Ports

| Port | Protocol | Purpose |
| --- | --- | --- |
| `18545` | HTTP JSON-RPC | Local wallet, explorer, and operator queries |
| `31333` | TCP P2P | Peer connections, block sync, gossip, relay |

For a public node, expose `31333/tcp` from the host or cloud firewall. If `31333` is not reachable, the node can still connect outbound to validators, but other peers may not be able to dial it.

## Persistent Data

Use a Docker volume for `/data`:

```bash
docker run -d --name ace-node \
  -p 127.0.0.1:18545:18545 \
  -p 31333:31333 \
  -v ace-node-data:/data \
  acechain/ace-node:latest
```

Removing the container does not delete synced data. Removing the volume resets the node.

## Public Registration

Set `ACE_PUBLIC_NODE_REGISTRY_URL` to register the node with the portal registry:

```bash
-e ACE_PUBLIC_NODE_REGISTRY_URL=https://testnet.acechain.io
```

The node periodically reports its peer ID, chain ID, version, P2P port, role, and capabilities. The portal may infer the public IP from the registration request if no explicit public multiaddr is provided.

If the node is behind NAT and the inferred address is wrong, set:

```bash
-e ACE_PUBLIC_NODE_MULTIADDR=/ip4/YOUR_PUBLIC_IP/tcp/31333
```

## Peer Discovery

Set `ACE_PEER_DISCOVERY_RPC_URLS` to let the node pull known public peers and dial them automatically:

```bash
-e ACE_PEER_DISCOVERY_RPC_URLS=https://testnet.acechain.io/rpc
```

Multiple RPC URLs can be comma-separated.

## Logs

Basic logs:

```bash
docker logs -f ace-node
```

More P2P detail:

```bash
docker rm -f ace-node
docker run -d --name ace-node \
  -e RUST_LOG=info,ace_p2p=debug \
  -p 127.0.0.1:18545:18545 \
  -p 31333:31333 \
  -v ace-node-data:/data \
  acechain/ace-node:latest
```
