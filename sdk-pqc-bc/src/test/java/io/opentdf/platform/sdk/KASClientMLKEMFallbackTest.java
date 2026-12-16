package io.opentdf.platform.sdk;

import com.connectrpc.ProtocolClientConfig;
import com.connectrpc.extensions.GoogleJavaProtobufStrategy;
import com.connectrpc.impl.ProtocolClient;
import com.connectrpc.okhttp.ConnectOkHttpClient;
import com.connectrpc.protocols.GETConfiguration;
import com.google.gson.Gson;
import com.google.protobuf.ByteString;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.opentdf.platform.kas.AccessServiceGrpc;
import io.opentdf.platform.kas.RewrapRequest;
import io.opentdf.platform.kas.RewrapResponse;
import io.opentdf.platform.sdk.pqc.bc.MLKEMAlgorithm;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.function.BiFunction;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * End-to-end tests for {@link KASClient} with {@code BouncyCastleKemProvider} on the classpath:
 * verifies default {@code mlkem:1024} session encryption, automatic one-time {@code rsa:4096}
 * fallback on {@code INVALID_ARGUMENT} {@code clientPublicKey} rejections when omitted, and strict
 * fail-closed behavior for explicit selections and non-{@code clientPublicKey} errors.
 */
class KASClientMLKEMFallbackTest {

    private final OkHttpClient httpClient = new OkHttpClient.Builder()
            .protocols(List.of(Protocol.H2_PRIOR_KNOWLEDGE))
            .build();

    private final BiFunction<OkHttpClient, String, ProtocolClient> clientFactory = (client, endpoint) ->
            new ProtocolClient(
                    new ConnectOkHttpClient(httpClient),
                    new ProtocolClientConfig(
                            endpoint,
                            new GoogleJavaProtobufStrategy(),
                            ProtocolType.GRPC.getNetworkProtocol(),
                            null,
                            GETConfiguration.Enabled.INSTANCE));

    @Test
    void defaultNullSendsMlkem1024AndDecryptsResponse() throws Exception {
        KeyPair serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase service = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    KASClient.RewrapRequestBody req = decodeRewrapBody(request);
                    receivedClientKeys.add(req.clientPublicKey);

                    byte[] dek = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                    byte[] rawMlkem1024Pub = MLKEMAlgorithm.MLKEM_1024.pubKeyFromPem(req.clientPublicKey);
                    byte[] wrapped = MLKEMAlgorithm.MLKEM_1024.wrapDEK(rawMlkem1024Pub, dek);

                    responseObserver.onNext(RewrapResponse.newBuilder()
                            .setEntityWrappedKey(ByteString.copyFrom(wrapped))
                            .build());
                    responseObserver.onCompleted();
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server server = startServer(service);
        try (KASClient kas = newKasClient()) {
            byte[] dek = randomDek();
            Manifest.KeyAccess keyAccess = rsaKeyAccess(server, serverKeypair, dek);

            byte[] unwrapped = kas.unwrap(keyAccess, "the policy", null);
            assertThat(unwrapped).containsExactly(dek);
        } finally {
            server.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(1);
        assertThat(MLKEMAlgorithm.MLKEM_1024.pubKeyFromPem(receivedClientKeys.get(0)))
                .hasSize(MLKEMAlgorithm.MLKEM_1024.publicKeySize());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "clientPublicKey parse failure",
            "clientPublicKey unsupported type",
            "invalid client public key"
    })
    void defaultNullFallsBackOnceToRsa4096OnClientPublicKeyInvalidArgument(String errorDesc) throws Exception {
        KeyPair serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase service = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    KASClient.RewrapRequestBody req = decodeRewrapBody(request);
                    receivedClientKeys.add(req.clientPublicKey);

                    if (isMlkem1024Pem(req.clientPublicKey)) {
                        responseObserver.onError(Status.INVALID_ARGUMENT
                                .withDescription(errorDesc)
                                .asRuntimeException());
                        return;
                    }

                    byte[] dek = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                    byte[] wrapped = new AsymEncryption(req.clientPublicKey).encrypt(dek);

                    responseObserver.onNext(RewrapResponse.newBuilder()
                            .setEntityWrappedKey(ByteString.copyFrom(wrapped))
                            .build());
                    responseObserver.onCompleted();
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server server = startServer(service);
        try (KASClient kas = newKasClient()) {
            byte[] dek = randomDek();
            Manifest.KeyAccess keyAccess = rsaKeyAccess(server, serverKeypair, dek);

            byte[] unwrapped = kas.unwrap(keyAccess, "the policy", null);
            assertThat(unwrapped).containsExactly(dek);
        } finally {
            server.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(2);
        assertThat(isMlkem1024Pem(receivedClientKeys.get(0))).isTrue();
        assertThat(parseRsaPublicKey(receivedClientKeys.get(1)).getModulus().bitLength()).isEqualTo(4096);
    }

    @Test
    void explicitMlkem1024NeverFallsBackOnClientPublicKeyInvalidArgument() throws Exception {
        KeyPair serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase service = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    KASClient.RewrapRequestBody req = decodeRewrapBody(request);
                    receivedClientKeys.add(req.clientPublicKey);
                    responseObserver.onError(Status.INVALID_ARGUMENT
                            .withDescription("clientPublicKey parse failure")
                            .asRuntimeException());
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server server = startServer(service);
        try (KASClient kas = newKasClient()) {
            Manifest.KeyAccess keyAccess = rsaKeyAccess(server, serverKeypair, randomDek());

            assertThrows(SDK.KasBadRequestException.class,
                    () -> kas.unwrap(keyAccess, "the policy", KeyType.MLKEM1024Key));
        } finally {
            server.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(1);
        assertThat(isMlkem1024Pem(receivedClientKeys.get(0))).isTrue();
    }

    @Test
    void defaultNullRetriesAtMostOnceWhenFallbackAlsoFails() throws Exception {
        KeyPair serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase service = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    KASClient.RewrapRequestBody req = decodeRewrapBody(request);
                    receivedClientKeys.add(req.clientPublicKey);
                    responseObserver.onError(Status.INVALID_ARGUMENT
                            .withDescription("clientPublicKey parse failure")
                            .asRuntimeException());
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server server = startServer(service);
        try (KASClient kas = newKasClient()) {
            Manifest.KeyAccess keyAccess = rsaKeyAccess(server, serverKeypair, randomDek());

            assertThrows(SDK.KasBadRequestException.class,
                    () -> kas.unwrap(keyAccess, "the policy", null));
        } finally {
            server.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(2);
        assertThat(isMlkem1024Pem(receivedClientKeys.get(0))).isTrue();
        assertThat(parseRsaPublicKey(receivedClientKeys.get(1)).getModulus().bitLength()).isEqualTo(4096);
    }

    @Test
    void defaultNullDoesNotFallBackOnNonClientPublicKeyErrors() throws Exception {
        assertNoFallbackForStatus(Status.INVALID_ARGUMENT.withDescription("bad request"),
                SDK.KasBadRequestException.class);
        assertNoFallbackForStatus(Status.UNAUTHENTICATED.withDescription("unauthorized"),
                SDKException.class);
        assertNoFallbackForStatus(Status.PERMISSION_DENIED.withDescription("forbidden"),
                SDKException.class);
        assertNoFallbackForStatus(Status.INTERNAL.withDescription("internal server error"),
                SDKException.class);
    }

    private void assertNoFallbackForStatus(Status status, Class<? extends Throwable> expectedException)
            throws Exception {
        KeyPair serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase service = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    KASClient.RewrapRequestBody req = decodeRewrapBody(request);
                    receivedClientKeys.add(req.clientPublicKey);
                    responseObserver.onError(status.asRuntimeException());
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server server = startServer(service);
        try (KASClient kas = newKasClient()) {
            Manifest.KeyAccess keyAccess = rsaKeyAccess(server, serverKeypair, randomDek());

            assertThrows(expectedException, () -> kas.unwrap(keyAccess, "the policy", null));
        } finally {
            server.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(1);
        assertThat(isMlkem1024Pem(receivedClientKeys.get(0))).isTrue();
    }

    private KASClient newKasClient() {
        KeyPair dpopKeypair = CryptoUtils.generateRSAKeypair();
        RSAKey dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic())
                .privateKey(dpopKeypair.getPrivate())
                .build();
        return new KASClient(httpClient, clientFactory, new DefaultSrtSigner(dpopKey), true);
    }

    private static Server startServer(AccessServiceGrpc.AccessServiceImplBase service) throws IOException {
        return ServerBuilder
                .forPort(0)
                .directExecutor()
                .addService(service)
                .build()
                .start();
    }

    private static KASClient.RewrapRequestBody decodeRewrapBody(RewrapRequest request) throws Exception {
        String requestBodyJson = SignedJWT.parse(request.getSignedRequestToken())
                .getJWTClaimsSet()
                .getStringClaim("requestBody");
        return new Gson().fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);
    }

    private static byte[] randomDek() {
        byte[] dek = new byte[32];
        new Random().nextBytes(dek);
        return dek;
    }

    private static Manifest.KeyAccess rsaKeyAccess(Server server, KeyPair serverKeypair, byte[] dek) {
        Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
        keyAccess.url = "http://localhost:" + server.getPort();
        keyAccess.wrappedKey = Base64.getEncoder().encodeToString(
                new AsymEncryption(serverKeypair.getPublic()).encrypt(dek));
        return keyAccess;
    }

    private static boolean isMlkem1024Pem(String pem) {
        try {
            MLKEMAlgorithm.MLKEM_1024.pubKeyFromPem(pem);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static RSAPublicKey parseRsaPublicKey(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }
}
