import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** Small dependency-free HTTP client for the ACE invoice gateway. */
public final class InvoiceGatewayClient {
    public static final class GatewayException extends RuntimeException {
        public final int status;
        public final String responseBody;

        public GatewayException(int status, String responseBody) {
            super("gateway returned HTTP " + status + ": " + responseBody);
            this.status = status;
            this.responseBody = responseBody;
        }
    }

    private final HttpClient http;
    private final String baseUrl;
    private final String token;
    private final Duration requestTimeout;

    public InvoiceGatewayClient(String baseUrl, String token) {
        this(baseUrl, token, Duration.ofSeconds(120));
    }

    public InvoiceGatewayClient(String baseUrl, String token, Duration requestTimeout) {
        if (baseUrl == null || baseUrl.trim().isEmpty()) {
            throw new IllegalArgumentException("baseUrl is required");
        }
        this.baseUrl = baseUrl.trim().replaceAll("/+$", "");
        this.token = token == null ? "" : token.trim();
        this.requestTimeout = requestTimeout;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    public String health() throws IOException, InterruptedException {
        return request("GET", "/health", null);
    }

    public String mintInvoice(String requestJson) throws IOException, InterruptedException {
        if (requestJson == null || requestJson.trim().isEmpty()) {
            throw new IllegalArgumentException("requestJson is required");
        }
        return request("POST", "/v1/invoices/mint", requestJson);
    }

    private String request(String method, String path, String body) throws IOException, InterruptedException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
                .timeout(requestTimeout)
                .header("Accept", "application/json");
        if (!token.isEmpty()) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (body == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        }
        HttpResponse<String> response = http.send(
                builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new GatewayException(response.statusCode(), response.body());
        }
        return response.body();
    }
}
