import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads an invoice request JSON file and posts it to the ACE invoice gateway. */
public final class MintInvoice {
    public static void main(String[] args) {
        String baseUrl = env("GATEWAY_URL", "http://127.0.0.1:8787");
        String token = env("ACE_GATEWAY_TOKEN", "");
        String requestFile = args.length > 0 ? args[0] : "invoice-request.json";
        try {
            String requestJson = Files.readString(Path.of(requestFile), StandardCharsets.UTF_8);
            String response = new InvoiceGatewayClient(baseUrl, token).mintInvoice(requestJson);
            System.out.println(response);
        } catch (InvoiceGatewayClient.GatewayException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        } catch (IOException | InterruptedException e) {
            System.err.println("mint failed: " + e.getMessage());
            System.exit(1);
        }
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.trim().isEmpty() ? fallback : value.trim();
    }
}
