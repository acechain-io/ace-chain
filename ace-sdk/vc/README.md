# @acechain/ace-vc

Verifiable credentials on ACE. An issuer registers a key and a domain proof, then delivers each credential to the holder's account as an encrypted, soulbound NFT their wallet opens.

- `/issuer`: the trusted-issuer application (proof of possession) and the `/.well-known/ace-vc-issuer.json` domain proof file.
- `/node/issuer`: server-side issuance with the registered issuer key, encrypted delivery and holder contact-card reads.

```ts
import { issuerProofFile } from "@acechain/ace-vc/issuer";

const proof = issuerProofFile(122766, issuerPubkeyHex);
```

Reference: https://testnet.acechain.io/rpc-docs/sdk.html#vc
