package io.opentdf.platform.sdk;

import com.connectrpc.Code;
import com.connectrpc.ConnectException;
import com.connectrpc.ProtocolClientConfig;
import com.connectrpc.extensions.GoogleJavaProtobufStrategy;
import com.connectrpc.impl.ProtocolClient;
import com.connectrpc.okhttp.ConnectOkHttpClient;
import com.connectrpc.protocols.GETConfiguration;
import com.connectrpc.protocols.NetworkProtocol;
import com.google.gson.Gson;
import com.google.protobuf.ByteString;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.opentdf.platform.kas.AccessServiceGrpc;
import io.opentdf.platform.kas.PublicKeyRequest;
import io.opentdf.platform.kas.PublicKeyResponse;
import io.opentdf.platform.kas.RewrapRequest;
import io.opentdf.platform.kas.RewrapResponse;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.nio.charset.StandardCharsets;

import static io.opentdf.platform.sdk.SDKBuilderTest.getRandomPort;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class KASClientTest {
    OkHttpClient httpClient = new OkHttpClient.Builder()
            .protocols(List.of(Protocol.H2_PRIOR_KNOWLEDGE))
            .build();

    BiFunction<OkHttpClient, String, ProtocolClient> aclientFactory = (OkHttpClient client, String endpoint) -> {
        return new ProtocolClient(
                new ConnectOkHttpClient(httpClient),
                new ProtocolClientConfig(endpoint, new GoogleJavaProtobufStrategy(), ProtocolType.GRPC.getNetworkProtocol(), null, GETConfiguration.Enabled.INSTANCE)
        );
    };

    @Test
    void testGettingPublicKey() throws IOException {
        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void publicKey(PublicKeyRequest request, StreamObserver<PublicKeyResponse> responseObserver) {
                var response = PublicKeyResponse.newBuilder().setPublicKey("тај је клуц").build();
                responseObserver.onNext(response);
                responseObserver.onCompleted();
            }
        };

        Server rewrapServer = null;
        try {
            rewrapServer = startServer(accessService);


            var keypair = CryptoUtils.generateRSAKeypair();
            var dpopKey = new RSAKey.Builder((RSAPublicKey) keypair.getPublic()).privateKey(keypair.getPrivate())
                    .build();
            try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
                Config.KASInfo kasInfo = new Config.KASInfo();
                kasInfo.URL = "http://localhost:" + rewrapServer.getPort();
                assertThat(kas.getPublicKey(kasInfo).PublicKey).isEqualTo("тај је клуц");
            }
        } finally {
            if (rewrapServer != null) {
                rewrapServer.shutdownNow();
            }
        }
    }

    @Test
    void testGettingKid() throws IOException {
        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void publicKey(PublicKeyRequest request, StreamObserver<PublicKeyResponse> responseObserver) {
                var response = PublicKeyResponse.newBuilder().setKid("r1").build();
                responseObserver.onNext(response);
                responseObserver.onCompleted();
            }
        };

        Server server = null;
        try {
            server = startServer(accessService);

            var keypair = CryptoUtils.generateRSAKeypair();
            var dpopKey = new RSAKey.Builder((RSAPublicKey) keypair.getPublic()).privateKey(keypair.getPrivate())
                    .build();
            try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
                Config.KASInfo kasInfo = new Config.KASInfo();
                kasInfo.URL = "http://localhost:" + server.getPort();
                assertThat(kas.getPublicKey(kasInfo).KID).isEqualTo("r1");
            } catch (Exception e) {
                throw e;
            }
        } finally {
            if (server != null) {
                server.shutdownNow();
            }
        }
    }

    @Test
    void testCallingRewrap() throws IOException {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var serverKeypair = CryptoUtils.generateRSAKeypair();
        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                SignedJWT signedJWT;
                try {
                    signedJWT = SignedJWT.parse(request.getSignedRequestToken());
                    JWSVerifier verifier = new RSASSAVerifier(dpopKey);
                    if (!signedJWT.verify(verifier)) {
                        responseObserver.onError(new JOSEException("Unable to verify signature"));
                        responseObserver.onCompleted();
                        return;
                    }
                } catch (JOSEException | ParseException e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                }

                String requestBodyJson;
                try {
                    requestBodyJson = signedJWT.getJWTClaimsSet().getStringClaim("requestBody");
                } catch (ParseException e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                }

                var gson = new Gson();
                var req = gson.fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);

                var decryptedKey = new AsymDecryption(serverKeypair.getPrivate())
                        .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                var encryptedKey = new AsymEncryption(req.clientPublicKey).encrypt(decryptedKey);

                responseObserver.onNext(
                        RewrapResponse.newBuilder().setEntityWrappedKey(ByteString.copyFrom(encryptedKey)).build());
                responseObserver.onCompleted();
            }
        };

        Server rewrapServer = null;
        try {
            rewrapServer = startServer(accessService);
            byte[] plaintextKey;
            byte[] rewrapResponse;
            try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {

                Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
                keyAccess.url = "http://localhost:" + rewrapServer.getPort();
                plaintextKey = new byte[32];
                new Random().nextBytes(plaintextKey);
                var serverWrappedKey = new AsymEncryption(serverKeypair.getPublic()).encrypt(plaintextKey);
                keyAccess.wrappedKey = Base64.getEncoder().encodeToString(serverWrappedKey);

                rewrapResponse = kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key);
            }
            assertThat(rewrapResponse).containsExactly(plaintextKey);
        } finally {
            if (rewrapServer != null) {
                rewrapServer.shutdownNow();
            }
        }
    }

    @Test
    void testConcurrentFirstRsaUnwrapsShareOneSessionKey() throws Exception {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());
        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    var requestBodyJson = SignedJWT.parse(request.getSignedRequestToken())
                            .getJWTClaimsSet().getStringClaim("requestBody");
                    var req = new Gson().fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);
                    receivedClientKeys.add(req.clientPublicKey);
                    var dek = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                    var rewrapped = new AsymEncryption(req.clientPublicKey).encrypt(dek);
                    responseObserver.onNext(
                            RewrapResponse.newBuilder().setEntityWrappedKey(ByteString.copyFrom(rewrapped)).build());
                    responseObserver.onCompleted();
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        int callers = 8;
        Server rewrapServer = startServer(accessService);
        ExecutorService pool = Executors.newFixedThreadPool(callers);
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:" + rewrapServer.getPort();
            byte[] plaintextKey = new byte[32];
            new Random().nextBytes(plaintextKey);
            keyAccess.wrappedKey = Base64.getEncoder().encodeToString(
                    new AsymEncryption(serverKeypair.getPublic()).encrypt(plaintextKey));

            // Release all callers together so they race the lazy RSA keypair initialization.
            CountDownLatch start = new CountDownLatch(1);
            List<Future<byte[]>> results = new ArrayList<>();
            for (int i = 0; i < callers; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key);
                }));
            }
            start.countDown();
            for (Future<byte[]> result : results) {
                assertThat(result.get(30, TimeUnit.SECONDS)).containsExactly(plaintextKey);
            }
        } finally {
            pool.shutdownNow();
            rewrapServer.shutdownNow();
        }

        // Every request carried a public key, and all of them the same one.
        assertThat(receivedClientKeys.size()).isEqualTo(callers);
        assertThat(receivedClientKeys.stream().allMatch(Objects::nonNull)).isTrue();
        assertThat(new HashSet<>(receivedClientKeys).size()).isEqualTo(1);
    }

    @Test
    void testMlkemSessionKeyWithoutProviderFailsBeforeRewrap() {
        // sdk's own test classpath has no KemProvider (see KemProvidersTest), which is
        // the fips deployment shape. Asking for an ML-KEM session key must fail with the
        // actionable SDKException before any request is sent; the URL is never contacted.
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:1";
            var thrown = assertThrows(SDKException.class,
                    () -> kas.unwrap(keyAccess, "the policy", KeyType.MLKEM768Key));
            assertThat(thrown.getMessage()).contains("sdk-pqc-bc");
        }
    }

    @Test
    void testCustomSrtSignerIsUsed() throws IOException {
        var serverKeypair = CryptoUtils.generateRSAKeypair();
        var signingInput = new AtomicReference<byte[]>();
        var signedToken = new AtomicReference<String>();
        var signingKeypair = CryptoUtils.generateRSAKeypair();
        var signingKey = new RSAKey.Builder((RSAPublicKey) signingKeypair.getPublic())
                .privateKey(signingKeypair.getPrivate())
                .build();
        SrtSigner srtSigner = new SrtSigner() {
            @Override
            public byte[] sign(byte[] input) {
                signingInput.set(input);
                try {
                    return new RSASSASigner(signingKey)
                            .sign(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), input)
                            .decode();
                } catch (JOSEException e) {
                    throw new AssertionError("Signing failed unexpectedly in test", e);
                }
            }

            @Override
            public String alg() {
                return "RS256";
            }
        };

        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                signedToken.set(request.getSignedRequestToken());
                SignedJWT signedJWT;
                try {
                    signedJWT = SignedJWT.parse(request.getSignedRequestToken());
                    JWSVerifier verifier = new RSASSAVerifier(new RSAKey.Builder((RSAPublicKey) signingKeypair.getPublic()).build());
                    if (!signedJWT.verify(verifier)) {
                        responseObserver.onError(new JOSEException("Unable to verify signature"));
                        responseObserver.onCompleted();
                        return;
                    }
                } catch (ParseException e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                } catch (JOSEException e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                }

                String requestBodyJson;
                try {
                    requestBodyJson = signedJWT.getJWTClaimsSet().getStringClaim("requestBody");
                } catch (ParseException e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                }

                var gson = new Gson();
                var req = gson.fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);

                byte[] decryptedKey;
                try {
                    decryptedKey = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                } catch (Exception e) {
                    responseObserver.onError(e);
                    responseObserver.onCompleted();
                    return;
                }
                var encryptedKey = new AsymEncryption(req.clientPublicKey).encrypt(decryptedKey);

                responseObserver.onNext(
                        RewrapResponse.newBuilder().setEntityWrappedKey(ByteString.copyFrom(encryptedKey)).build());
                responseObserver.onCompleted();
            }
        };

        Server rewrapServer = null;
        try {
            rewrapServer = startServer(accessService);
            byte[] plaintextKey;
            byte[] rewrapResponse;
            try (var kas = new KASClient(httpClient, aclientFactory, srtSigner, true)) {
                Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
                keyAccess.url = "http://localhost:" + rewrapServer.getPort();
                plaintextKey = new byte[32];
                new Random().nextBytes(plaintextKey);
                var serverWrappedKey = new AsymEncryption(serverKeypair.getPublic()).encrypt(plaintextKey);
                keyAccess.wrappedKey = Base64.getEncoder().encodeToString(serverWrappedKey);

                rewrapResponse = kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key);
            }
            assertThat(rewrapResponse).containsExactly(plaintextKey);
            assertThat(signingInput.get()).isNotNull();
            var tokenParts = signedToken.get().split("\\.", 3);
            assertThat(tokenParts.length).isEqualTo(3);
            var expectedSigningInput = (tokenParts[0] + "." + tokenParts[1]).getBytes(StandardCharsets.US_ASCII);
            assertThat(signingInput.get()).containsExactly(expectedSigningInput);
        } finally {
            if (rewrapServer != null) {
                rewrapServer.shutdownNow();
            }
        }
    }

    @Test
    void testSrtSignerAlgMismatchRejected() {
        SrtSigner srtSigner = new SrtSigner() {
            @Override
            public byte[] sign(byte[] input) {
                return new byte[0];
            }

            @Override
            public String alg() {
                return "none";
            }
        };

        assertThrows(SDKException.class, () -> new KASClient(httpClient, aclientFactory, srtSigner, true));
    }

    @Test
    void testAddressNormalizationWithHTTPSClient() {
        var lastAddress = new AtomicReference<String>();
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var httpsKASClient = new KASClient(httpClient, (client, addr) -> {
            lastAddress.set(addr);
            return aclientFactory.apply(client, addr);
        }, new DefaultSrtSigner(dpopKey), false);

        var stub = httpsKASClient.getStub("http://localhost:8080");
        assertThat(lastAddress.get()).isEqualTo("https://localhost:8080");
        var otherStub = httpsKASClient.getStub("https://localhost:8080");
        assertThat(lastAddress.get()).isEqualTo("https://localhost:8080");
        assertThat(stub).isSameAs(otherStub);
    }

    @Test
    void testAddressNormalizationWithInsecureHTTPClient() {
        var lastAddress = new AtomicReference<String>();
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var httpsKASClient = new KASClient(httpClient, (client, addr) -> {
            lastAddress.set(addr);
            return aclientFactory.apply(client, addr);
        }, new DefaultSrtSigner(dpopKey), true);

        var c1 = httpsKASClient.getStub("http://example.org");
        assertThat(lastAddress.get()).isEqualTo("http://example.org:80");
        var c2 = httpsKASClient.getStub("example.org:80");
        assertThat(lastAddress.get()).isEqualTo("http://example.org:80");
        assertThat(c1).isSameAs(c2);
    }

    @Test
    void testRsa2048Rsa3072AndRsa4096UseDistinctKeySizesAndCachePerSize() throws Exception {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    var requestBodyJson = SignedJWT.parse(request.getSignedRequestToken())
                            .getJWTClaimsSet().getStringClaim("requestBody");
                    var req = new Gson().fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);
                    receivedClientKeys.add(req.clientPublicKey);
                    var dek = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                    var rewrapped = new AsymEncryption(req.clientPublicKey).encrypt(dek);
                    responseObserver.onNext(
                            RewrapResponse.newBuilder().setEntityWrappedKey(ByteString.copyFrom(rewrapped)).build());
                    responseObserver.onCompleted();
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server rewrapServer = startServer(accessService);
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:" + rewrapServer.getPort();
            byte[] plaintextKey = new byte[32];
            new Random().nextBytes(plaintextKey);
            keyAccess.wrappedKey = Base64.getEncoder().encodeToString(
                    new AsymEncryption(serverKeypair.getPublic()).encrypt(plaintextKey));

            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key)).containsExactly(plaintextKey);
            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA3072Key)).containsExactly(plaintextKey);
            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA4096Key)).containsExactly(plaintextKey);
            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key)).containsExactly(plaintextKey);
            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA3072Key)).containsExactly(plaintextKey);
            assertThat(kas.unwrap(keyAccess, "the policy", KeyType.RSA4096Key)).containsExactly(plaintextKey);
        } finally {
            rewrapServer.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(6);
        assertThat(parseRsaPublicKey(receivedClientKeys.get(0)).getModulus().bitLength()).isEqualTo(2048);
        assertThat(parseRsaPublicKey(receivedClientKeys.get(1)).getModulus().bitLength()).isEqualTo(3072);
        assertThat(parseRsaPublicKey(receivedClientKeys.get(2)).getModulus().bitLength()).isEqualTo(4096);
        // Cached per key size: repeated calls reuse the same PEM for each size.
        assertThat(receivedClientKeys.get(3)).isEqualTo(receivedClientKeys.get(0));
        assertThat(receivedClientKeys.get(4)).isEqualTo(receivedClientKeys.get(1));
        assertThat(receivedClientKeys.get(5)).isEqualTo(receivedClientKeys.get(2));
        assertThat(receivedClientKeys.get(0)).isNotEqualTo(receivedClientKeys.get(1));
        assertThat(receivedClientKeys.get(1)).isNotEqualTo(receivedClientKeys.get(2));
        assertThat(receivedClientKeys.get(0)).isNotEqualTo(receivedClientKeys.get(2));
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {
            "HybridXWingKey", "HybridSecp256r1MLKEM768Key", "HybridSecp384r1MLKEM1024Key"
    })
    void testUnsupportedSessionEncryptionMechanismRejectedBeforeRewrap(KeyType unsupported) {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:1";
            var thrown = assertThrows(SDKException.class,
                    () -> kas.unwrap(keyAccess, "the policy", unsupported));
            assertThat(thrown.getMessage()).contains("Unsupported session encryption mechanism: " + unsupported);
        }
    }

    @Test
    void testOmittedDefaultFallsBackDirectlyToRsa4096WhenNoKemProviderOnClasspath() throws Exception {
        // Core sdk test classpath has no KemProvider (same shape as fips profile).
        // Omitting sessionKeyType (null) must fall back directly to RSA-4096 in a single request.
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        var serverKeypair = CryptoUtils.generateRSAKeypair();
        List<String> receivedClientKeys = Collections.synchronizedList(new ArrayList<>());

        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                try {
                    var requestBodyJson = SignedJWT.parse(request.getSignedRequestToken())
                            .getJWTClaimsSet().getStringClaim("requestBody");
                    var req = new Gson().fromJson(requestBodyJson, KASClient.RewrapRequestBody.class);
                    receivedClientKeys.add(req.clientPublicKey);
                    var dek = new AsymDecryption(serverKeypair.getPrivate())
                            .decrypt(Base64.getDecoder().decode(req.keyAccess.wrappedKey));
                    var rewrapped = new AsymEncryption(req.clientPublicKey).encrypt(dek);
                    responseObserver.onNext(
                            RewrapResponse.newBuilder().setEntityWrappedKey(ByteString.copyFrom(rewrapped)).build());
                    responseObserver.onCompleted();
                } catch (Exception e) {
                    responseObserver.onError(e);
                }
            }
        };

        Server rewrapServer = startServer(accessService);
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:" + rewrapServer.getPort();
            byte[] plaintextKey = new byte[32];
            new Random().nextBytes(plaintextKey);
            keyAccess.wrappedKey = Base64.getEncoder().encodeToString(
                    new AsymEncryption(serverKeypair.getPublic()).encrypt(plaintextKey));

            byte[] unwrapped = kas.unwrap(keyAccess, "the policy", null);
            assertThat(unwrapped).containsExactly(plaintextKey);
        } finally {
            rewrapServer.shutdownNow();
        }

        assertThat(receivedClientKeys).hasSize(1);
        assertThat(parseRsaPublicKey(receivedClientKeys.get(0)).getModulus().bitLength()).isEqualTo(4096);
    }

    @Test
    void testExplicitMlkem1024WithoutProviderStillFails() {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:1";
            var thrown = assertThrows(SDKException.class,
                    () -> kas.unwrap(keyAccess, "the policy", KeyType.MLKEM1024Key));
            assertThat(thrown.getMessage()).contains("sdk-pqc-bc");
        }
    }

    @Test
    void testInvalidArgumentThrowsKasBadRequestException() throws Exception {
        var dpopKeypair = CryptoUtils.generateRSAKeypair();
        var dpopKey = new RSAKey.Builder((RSAPublicKey) dpopKeypair.getPublic()).privateKey(dpopKeypair.getPrivate())
                .build();
        AccessServiceGrpc.AccessServiceImplBase accessService = new AccessServiceGrpc.AccessServiceImplBase() {
            @Override
            public void rewrap(RewrapRequest request, StreamObserver<RewrapResponse> responseObserver) {
                responseObserver.onError(Status.INVALID_ARGUMENT
                        .withDescription("bad request")
                        .asRuntimeException());
            }
        };

        Server rewrapServer = startServer(accessService);
        try (var kas = new KASClient(httpClient, aclientFactory, new DefaultSrtSigner(dpopKey), true)) {
            Manifest.KeyAccess keyAccess = new Manifest.KeyAccess();
            keyAccess.url = "http://localhost:" + rewrapServer.getPort();
            keyAccess.wrappedKey = "unused";
            assertThrows(SDK.KasBadRequestException.class,
                    () -> kas.unwrap(keyAccess, "the policy", KeyType.RSA2048Key));
        } finally {
            rewrapServer.shutdownNow();
        }
    }

    @Test
    void testIsClientPublicKeyRejectionClassification() {
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.INVALID_ARGUMENT, "clientPublicKey parse failure", null, Collections.emptyMap())))
                .isTrue();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.INVALID_ARGUMENT, "clientPublicKey unsupported type", null, Collections.emptyMap())))
                .isTrue();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.INVALID_ARGUMENT, "invalid client public key", null, Collections.emptyMap())))
                .isTrue();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.INVALID_ARGUMENT, "bad request", null, Collections.emptyMap())))
                .isFalse();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.PERMISSION_DENIED, "clientPublicKey parse failure", null, Collections.emptyMap())))
                .isFalse();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.UNAUTHENTICATED, "clientPublicKey parse failure", null, Collections.emptyMap())))
                .isFalse();
        assertThat(KASClient.isClientPublicKeyRejection(
                new ConnectException(Code.INTERNAL_ERROR, "clientPublicKey parse failure", null, Collections.emptyMap())))
                .isFalse();
        assertThat(KASClient.isClientPublicKeyRejection(null)).isFalse();
    }

    private static RSAPublicKey parseRsaPublicKey(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private static Server startServer(AccessServiceGrpc.AccessServiceImplBase accessService) throws IOException {
        return ServerBuilder
                .forPort(getRandomPort())
                .directExecutor()
                .addService(accessService)
                .build()
                .start();
    }
}
