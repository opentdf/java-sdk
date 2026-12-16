package io.opentdf.platform.sdk;

import com.connectrpc.Code;
import com.connectrpc.ConnectException;
import com.connectrpc.impl.ProtocolClient;
import com.google.gson.Gson;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.opentdf.platform.kas.AccessServiceClient;
import io.opentdf.platform.kas.PublicKeyRequest;
import io.opentdf.platform.kas.PublicKeyResponse;
import io.opentdf.platform.kas.RewrapRequest;
import io.opentdf.platform.kas.RewrapResponse;
import io.opentdf.platform.sdk.SDK.KasBadRequestException;
import io.opentdf.platform.sdk.spi.KemProvider;
import io.opentdf.platform.sdk.spi.KemProviders;

import okhttp3.OkHttpClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.regex.Pattern;

import static io.opentdf.platform.sdk.TDF.GLOBAL_KEY_SALT;

/**
 * A client implementation that communicates with a Key Access Service (KAS).
 * This class provides methods to retrieve public keys, unwrap encrypted keys,
 * and manage key caches.
 */
class KASClient implements SDK.KAS {

    private static final KeyType DEFAULT_SESSION_ENCRYPTION_MECHANISM = KeyType.MLKEM1024Key;
    private static final KeyType FALLBACK_SESSION_ENCRYPTION_MECHANISM = KeyType.RSA4096Key;
    private static final Pattern CLIENT_PUBLIC_KEY_ERROR_PATTERN =
            Pattern.compile("client\\s*public\\s*key", Pattern.CASE_INSENSITIVE);

    private final OkHttpClient httpClient;
    private final BiFunction<OkHttpClient, String, ProtocolClient> protocolClientFactory;
    private final boolean usePlaintext;
    private final JWSSigner signer;
    // RSA session keypairs cached lazily per key size (2048, 3072, or 4096) and reused
    // across rewrap calls. Each slot publishes both halves together inside an
    // immutable RsaSessionKey so no thread can see a private key without its
    // matching public PEM.
    private final RsaSessionKeySlot rsa2048SessionKey = new RsaSessionKeySlot(KeyType.RSA2048Key.getRsaKeySize());
    private final RsaSessionKeySlot rsa3072SessionKey = new RsaSessionKeySlot(KeyType.RSA3072Key.getRsaKeySize());
    private final RsaSessionKeySlot rsa4096SessionKey = new RsaSessionKeySlot(KeyType.RSA4096Key.getRsaKeySize());
    private KASKeyCache kasKeyCache;

    private static final Logger log = LoggerFactory.getLogger(KASClient.class);

    /***
     * A client that communicates with KAS
     * 
     *                       communicate
     * @param srtSigner
     */
    KASClient(OkHttpClient httpClient, BiFunction<OkHttpClient, String, ProtocolClient> protocolClientFactory, SrtSigner srtSigner, boolean usePlaintext) {
        this.httpClient = httpClient;
        this.protocolClientFactory = protocolClientFactory;
        this.usePlaintext = usePlaintext;
        if (srtSigner == null) {
            throw new SDKException("srtSigner must be provided");
        }
        this.signer = new SrtJwsSigner(srtSigner);
        this.kasKeyCache = new KASKeyCache();
    }

    /**
     * {@inheritDoc}
     *
     * @deprecated Use the policy Attributes service's {@code GetKeyMappingsByFqns} RPC for keys
     *             mapped to attribute value FQNs, or {@link SDK#getBaseKey()} to read the platform's
     *             {@code base_key} from {@code .well-known} configuration.
     */
    @Override
    @Deprecated
    public Config.KASInfo getPublicKey(Config.KASInfo kasInfo) {
        Config.KASInfo cachedValue = this.kasKeyCache.get(kasInfo.URL, kasInfo.Algorithm, kasInfo.KID);
        if (cachedValue != null) {
            return cachedValue;
        }

        PublicKeyRequest request = (kasInfo.Algorithm == null || kasInfo.Algorithm.isEmpty())
                ? PublicKeyRequest.getDefaultInstance()
                : PublicKeyRequest.newBuilder().setAlgorithm(kasInfo.Algorithm).build();

        var req = getStub(kasInfo.URL).publicKeyBlocking(request, Collections.emptyMap()).execute();
        PublicKeyResponse resp;
        try {
            resp = RequestHelper.getOrThrow(req);
        } catch (ConnectException e) {
            throw new SDKException("error getting public key", e);
        }

        var kiCopy = new Config.KASInfo();
        kiCopy.KID = resp.getKid();
        kiCopy.PublicKey = resp.getPublicKey();
        kiCopy.URL = kasInfo.URL;
        kiCopy.Algorithm = kasInfo.Algorithm;

        this.kasKeyCache.store(kiCopy);
        return kiCopy;
    }

    @Override
    public KASKeyCache getKeyCache() {
        return this.kasKeyCache;
    }

    @Override
    public synchronized void close() {
        this.httpClient.dispatcher().cancelAll();
        this.httpClient.connectionPool().evictAll();
    }

    static class RewrapRequestBody {
        String policy;
        String clientPublicKey;
        Manifest.KeyAccess keyAccess;
    }

    private static final Gson gson = new Gson();

    /**
     * Session-key material generated for a single unwrap() call: the PEM to send to KAS, plus whichever private key
     * is needed to process the response. Closing it erases a KEM session key; the long-lived RSA key is untouched.
     */
    private static final class SessionKeyMaterial implements AutoCloseable {
        final String publicKeyPem;
        final ECKeyPair ecKeyPair;
        final KemProvider.KemSessionKey kemSessionKey;
        final AsymDecryption rsaDecryptor;

        SessionKeyMaterial(String publicKeyPem, ECKeyPair ecKeyPair, KemProvider.KemSessionKey kemSessionKey,
                AsymDecryption rsaDecryptor) {
            this.publicKeyPem = publicKeyPem;
            this.ecKeyPair = ecKeyPair;
            this.kemSessionKey = kemSessionKey;
            this.rsaDecryptor = rsaDecryptor;
        }

        @Override
        public void close() {
            if (kemSessionKey != null) {
                kemSessionKey.close();
            }
        }
    }

    /** The long-lived RSA session keypair: the decryptor for its private key and its public key as PEM. */
    private static final class RsaSessionKey {
        final AsymDecryption decryptor;
        final String publicKeyPem;

        RsaSessionKey(AsymDecryption decryptor, String publicKeyPem) {
            this.decryptor = decryptor;
            this.publicKeyPem = publicKeyPem;
        }
    }

    /** Thread-safe lazy holder for a single RSA session key size. */
    private static final class RsaSessionKeySlot {
        private final int keySize;
        private final AtomicReference<RsaSessionKey> key = new AtomicReference<>();
        private final Object lock = new Object();

        RsaSessionKeySlot(int keySize) {
            this.keySize = keySize;
        }

        RsaSessionKey getOrCreate() {
            RsaSessionKey current = key.get();
            if (current == null) {
                synchronized (lock) {
                    current = key.get();
                    if (current == null) {
                        var encryptionKeypair = CryptoUtils.generateRSAKeypair(keySize);
                        current = new RsaSessionKey(
                                new AsymDecryption(encryptionKeypair.getPrivate()),
                                CryptoUtils.getRSAPublicKeyPEM(encryptionKeypair.getPublic()));
                        key.set(current);
                    }
                }
            }
            return current;
        }
    }

    private static SessionKeyMaterial rsaSessionKeyMaterial(RsaSessionKeySlot slot) {
        RsaSessionKey rsaKey = slot.getOrCreate();
        return new SessionKeyMaterial(rsaKey.publicKeyPem, null, null, rsaKey.decryptor);
    }

    static boolean isClientPublicKeyRejection(ConnectException e) {
        if (e == null || e.getCode() != Code.INVALID_ARGUMENT) {
            return false;
        }
        String message = e.getMessage();
        return message != null && CLIENT_PUBLIC_KEY_ERROR_PATTERN.matcher(message).find();
    }

    private SessionKeyMaterial generateSessionKeyMaterial(KeyType sessionKeyType) {
        switch (sessionKeyType) {
            case EC256Key:
            case EC384Key:
            case EC521Key: {
                var curve = sessionKeyType.getECCurve();
                ECKeyPair ecKeyPair = new ECKeyPair(curve);
                return new SessionKeyMaterial(ecKeyPair.publicKeyInPEMFormat(), ecKeyPair, null, null);
            }
            case MLKEM768Key:
            case MLKEM1024Key: {
                KemProvider.KemSessionKey kemSessionKey;
                try {
                    kemSessionKey = KemProviders.get(sessionKeyType).generateSessionKey(sessionKeyType);
                } catch (UnsupportedOperationException e) {
                    throw new SDKException("cannot generate a " + sessionKeyType + " rewrap session key", e);
                }
                return new SessionKeyMaterial(kemSessionKey.publicKeyPEM(), null, kemSessionKey, null);
            }
            case RSA2048Key:
                return rsaSessionKeyMaterial(rsa2048SessionKey);
            case RSA3072Key:
                return rsaSessionKeyMaterial(rsa3072SessionKey);
            case RSA4096Key:
                return rsaSessionKeyMaterial(rsa4096SessionKey);
            default:
                throw new SDKException("Unsupported session encryption mechanism: " + sessionKeyType);
        }
    }

    private SessionKeyMaterial tryGenerateDefaultMlkemSessionKey() {
        Optional<KemProvider> provider = KemProviders.find(DEFAULT_SESSION_ENCRYPTION_MECHANISM);
        if (provider.isEmpty()) {
            log.debug("No KemProvider registered for {}; using {} for default rewrap session encryption",
                    DEFAULT_SESSION_ENCRYPTION_MECHANISM, FALLBACK_SESSION_ENCRYPTION_MECHANISM);
            return null;
        }
        try {
            KemProvider.KemSessionKey kemSessionKey =
                    provider.get().generateSessionKey(DEFAULT_SESSION_ENCRYPTION_MECHANISM);
            return new SessionKeyMaterial(kemSessionKey.publicKeyPEM(), null, kemSessionKey, null);
        } catch (UnsupportedOperationException e) {
            log.debug("Registered KemProvider cannot generate {} session keys ({}); using {} for default rewrap",
                    DEFAULT_SESSION_ENCRYPTION_MECHANISM, e.getMessage(), FALLBACK_SESSION_ENCRYPTION_MECHANISM);
            return null;
        }
    }

    private byte[] unwrapResponseKey(
            KeyType sessionKeyType, SessionKeyMaterial keyMaterial, RewrapResponse response, byte[] wrappedKey) {
        if (sessionKeyType.isEc()) {
            if (keyMaterial.ecKeyPair == null) {
                throw new SDKException("ECKeyPair is null. Unable to proceed with the unwrap operation.");
            }

            var kasEphemeralPublicKey = response.getSessionPublicKey();
            ECPublicKey publicKey;
            try {
                publicKey = ECKeyPair.publicKeyFromPem(kasEphemeralPublicKey);
            } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
                throw new SDKException("error decoding KAS session public key", e);
            }
            byte[] symKey = ECKeyPair.computeECDHKey(publicKey, keyMaterial.ecKeyPair.getPrivateKey());

            var sessionKey = ECKeyPair.calculateHKDF(GLOBAL_KEY_SALT, symKey);

            AesGcm gcm = new AesGcm(sessionKey);
            AesGcm.Encrypted encrypted = new AesGcm.Encrypted(wrappedKey);
            return gcm.decrypt(encrypted);
        }
        if (sessionKeyType.isMLKEM()) {
            if (keyMaterial.kemSessionKey == null) {
                throw new SDKException("KEM session key is null. Unable to proceed with the unwrap operation.");
            }
            return keyMaterial.kemSessionKey.unwrapDEK(wrappedKey);
        }
        if (sessionKeyType.isRsa()) {
            return keyMaterial.rsaDecryptor.decrypt(wrappedKey);
        }
        throw new SDKException("Unsupported session encryption mechanism: " + sessionKeyType);
    }

    @Override
    public byte[] unwrap(Manifest.KeyAccess keyAccess, String policy, KeyType sessionKeyType) {
        if (sessionKeyType != null) {
            // Explicit caller selection: validate strictly and fail closed (never fall back).
            try (SessionKeyMaterial keyMaterial = generateSessionKeyMaterial(sessionKeyType)) {
                return rewrapOrThrow(keyAccess, policy, sessionKeyType, keyMaterial);
            }
        }

        // Omitted (auto-default): prefer mlkem:1024, falling back to rsa:4096 when no ML-KEM
        // provider can generate session keys (e.g., fips profile) or when the KAS rejects
        // the mlkem:1024 clientPublicKey with INVALID_ARGUMENT.
        SessionKeyMaterial defaultMaterial = tryGenerateDefaultMlkemSessionKey();
        if (defaultMaterial == null) {
            return unwrapWithFallback(keyAccess, policy);
        }

        try (SessionKeyMaterial keyMaterial = defaultMaterial) {
            return rewrap(keyAccess, policy, DEFAULT_SESSION_ENCRYPTION_MECHANISM, keyMaterial);
        } catch (ConnectException e) {
            if (isClientPublicKeyRejection(e)) {
                log.warn("KAS {} rejected {} clientPublicKey ({}); falling back to {} for rewrap",
                        keyAccess.url, DEFAULT_SESSION_ENCRYPTION_MECHANISM, e.getMessage(),
                        FALLBACK_SESSION_ENCRYPTION_MECHANISM);
                return unwrapWithFallback(keyAccess, policy);
            }
            throw translateRewrapError(e);
        }
    }

    private byte[] unwrapWithFallback(Manifest.KeyAccess keyAccess, String policy) {
        try (SessionKeyMaterial fallbackMaterial = generateSessionKeyMaterial(FALLBACK_SESSION_ENCRYPTION_MECHANISM)) {
            return rewrapOrThrow(keyAccess, policy, FALLBACK_SESSION_ENCRYPTION_MECHANISM, fallbackMaterial);
        }
    }

    private byte[] rewrapOrThrow(Manifest.KeyAccess keyAccess, String policy, KeyType sessionKeyType,
            SessionKeyMaterial keyMaterial) {
        try {
            return rewrap(keyAccess, policy, sessionKeyType, keyMaterial);
        } catch (ConnectException e) {
            throw translateRewrapError(e);
        }
    }

    private static SDKException translateRewrapError(ConnectException e) {
        if (e.getCode() == Code.INVALID_ARGUMENT) {
            // 400 Bad Request
            return new KasBadRequestException("rewrap request 400: " + e);
        }
        return new SDKException("error unwrapping key", e);
    }

    private byte[] rewrap(Manifest.KeyAccess keyAccess, String policy, KeyType sessionKeyType,
            SessionKeyMaterial keyMaterial) throws ConnectException {
        RewrapRequestBody body = new RewrapRequestBody();
        body.policy = policy;
        body.clientPublicKey = keyMaterial.publicKeyPem;
        body.keyAccess = keyAccess;

        var requestBody = gson.toJson(body);
        var claims = new JWTClaimsSet.Builder()
                .claim("requestBody", requestBody)
                .issueTime(Date.from(Instant.now()))
                .expirationTime(Date.from(Instant.now().plus(Duration.ofMinutes(1))))
                .build();

        var jws = new JWSHeader.Builder(JWSAlgorithm.RS256).build();
        SignedJWT jwt = new SignedJWT(jws, claims);
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new SDKException("error signing KAS request", e);
        }

        var request = RewrapRequest
                .newBuilder()
                .setSignedRequestToken(jwt.serialize())
                .build();
        var req = getStub(keyAccess.url).rewrapBlocking(request, Collections.emptyMap()).execute();
        RewrapResponse response = RequestHelper.getOrThrow(req);

        var wrappedKey = response.getEntityWrappedKey().toByteArray();
        return unwrapResponseKey(sessionKeyType, keyMaterial, response, wrappedKey);
    }

    private final HashMap<String, AccessServiceClient> stubs = new HashMap<>();

    // make this protected so we can test the address normalization logic
    synchronized AccessServiceClient getStub(String url) {
        return stubs.computeIfAbsent(AddressNormalizer.normalizeAddress(url, usePlaintext), (String address) -> {
            var client = protocolClientFactory.apply(httpClient, address);
            return new AccessServiceClient(client);
        });
    }

    private static final class SrtJwsSigner implements JWSSigner {
        private static final JWSAlgorithm EXPECTED_ALG = JWSAlgorithm.RS256;
        private final SrtSigner srtSigner;
        private final JCAContext jcaContext = new JCAContext();

        private SrtJwsSigner(SrtSigner srtSigner) {
            this.srtSigner = srtSigner;
            if (!EXPECTED_ALG.getName().equals(srtSigner.alg())) {
                throw new SDKException("unsupported SRT signing algorithm: " + srtSigner.alg());
            }
        }

        @Override
        public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
            if (!EXPECTED_ALG.equals(header.getAlgorithm())) {
                throw new JOSEException("SRT signer algorithm mismatch: " + header.getAlgorithm());
            }

            try {
                return Base64URL.encode(srtSigner.sign(signingInput));
            } catch (java.security.GeneralSecurityException e) {
                throw new JOSEException("error signing SRT payload", e);
            }
        }

        @Override
        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
            return Collections.singleton(EXPECTED_ALG);
        }

        @Override
        public JCAContext getJCAContext() {
            return jcaContext;
        }
    }
}
