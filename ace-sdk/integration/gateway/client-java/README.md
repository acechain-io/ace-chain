# Java gateway client

`InvoiceGatewayClient.java` is a dependency-free Java 11+ client for the ACE
invoice gateway. It uses `java.net.http.HttpClient` and does not need ACE-GF,
the mnemonic, or the passphrase; the gateway holds the issuer identity.

`MintInvoice.java` reads an invoice request JSON file and prints the gateway
response.

## Compile and run

From `ace-sdk/integration/gateway/client-java`:

```bash
mkdir -p /tmp/ace-invoice-java
javac -d /tmp/ace-invoice-java InvoiceGatewayClient.java MintInvoice.java

GATEWAY_URL=http://127.0.0.1:8787 \
ACE_GATEWAY_TOKEN=change-me \
java -cp /tmp/ace-invoice-java MintInvoice ../client-curl/invoice-request.json
```

The request JSON is the same body documented in `../README.md`: include
`invoice`, a signed `recipient.card`, and optionally `requestId`, `collection`,
and `registerGraphDocument`.

## Library use

```java
InvoiceGatewayClient client = new InvoiceGatewayClient(
        "http://127.0.0.1:8787", System.getenv("ACE_GATEWAY_TOKEN"));

String health = client.health();
String response = client.mintInvoice(requestJson);
```

Non-2xx responses throw `InvoiceGatewayClient.GatewayException` with `status`
and `responseBody`. The gateway returns `401` when the bearer token is missing
or wrong, and `409` when the same `requestId` is reused for a different
request.
