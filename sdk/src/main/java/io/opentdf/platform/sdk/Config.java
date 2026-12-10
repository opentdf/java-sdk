package io.opentdf.platform.sdk;

import io.opentdf.platform.policy.KeyAccessServer;
import io.opentdf.platform.policy.SimpleKasKey;
import io.opentdf.platform.policy.Value;
import io.opentdf.platform.sdk.Autoconfigure.AttributeValueFQN;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Configuration class for setting various configurations related to TDF.
 * Contains nested classes and enums for specific configuration settings.
 */
public class Config {

    public static final int TDF3_KEY_SIZE = 2048;
    public static final int DEFAULT_SEGMENT_SIZE = 2 * 1024 * 1024; // 2mb
    public static final int MAX_SEGMENT_SIZE = DEFAULT_SEGMENT_SIZE * 2;
    public static final int MIN_SEGMENT_SIZE = 16 * 1024;       // not currently enforced in parsing due to existing payloads in testing
    public static final String KAS_PUBLIC_KEY_PATH = "/kas_public_key";
    public static final String DEFAULT_MIME_TYPE = "application/octet-stream";
    private static Logger logger = LoggerFactory.getLogger(Config.class);

    public enum TDFFormat {
        JSONFormat,
        XMLFormat
    }

    public enum IntegrityAlgorithm {
        HS256,
        GMAC
    }

    public static class KASInfo implements Cloneable {
        public String URL;
        public String PublicKey;
        public String KID;
        public Boolean Default;
        public String Algorithm;

        @Override
        public KASInfo clone() {
            try {
                return (KASInfo) super.clone();
            } catch (CloneNotSupportedException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public String toString() {
            var sb = new StringBuilder("KASInfo{");
            if (this.URL != null) {
                sb.append("URL:\"").append(this.URL).append("\",");
            }
            if (this.PublicKey != null) {
                sb.append("PublicKey:\"").append(this.PublicKey).append("\",");
            }
            if (this.KID != null) {
                sb.append("KID:\"").append(this.KID).append("\",");
            }
            if (this.Default != null) {
                sb.append("Default:").append(this.Default).append(",");
            }
            if (this.Algorithm != null) {
                sb.append("Algorithm:\"").append(this.Algorithm).append("\",");
            }
            return sb.append("}").toString();
        }

        public static List<KASInfo> fromKeyAccessServer(KeyAccessServer kas) {
            var keys = kas.getPublicKey().getCached().getKeysList();
            if (keys.isEmpty()) {
                logger.warn("Invalid KAS key mapping for kas [{}]: publicKey is empty", kas.getUri());
                return Collections.emptyList();
            }
            return keys.stream().flatMap(ki -> {
                if (ki.getPem().isEmpty()) {
                    logger.warn("Invalid KAS key mapping for kas [{}]: publicKey PEM is empty", kas.getUri());
                    return Stream.empty();
                }
                Config.KASInfo kasInfo = new Config.KASInfo();
                kasInfo.URL = kas.getUri();
                kasInfo.KID = ki.getKid();
                kasInfo.Algorithm = KeyType.fromPublicKeyAlgorithm(ki.getAlg()).toString();
                kasInfo.PublicKey = ki.getPem();
                return Stream.of(kasInfo);
            }).collect(Collectors.toList());
        }

        public static KASInfo fromSimpleKasKey(SimpleKasKey ki) {
            Config.KASInfo kasInfo = new Config.KASInfo();
            kasInfo.URL = ki.getKasUri();
            kasInfo.KID = ki.getPublicKey().getKid();
            kasInfo.Algorithm = KeyType.fromAlgorithm(ki.getPublicKey().getAlgorithm()).toString();
            kasInfo.PublicKey = ki.getPublicKey().getPem();

            return kasInfo;
        }
    }

    public static class AssertionVerificationKeys {
        public AssertionConfig.AssertionKey defaultKey;
        public Map<String, AssertionConfig.AssertionKey> keys = new HashMap<>();

        Boolean isEmpty() {
            return this.defaultKey == null && this.keys.isEmpty();
        }

        AssertionConfig.AssertionKey getKey(String key) {
            var assertionKey = keys.get(key);
            if (assertionKey != null) {
                return assertionKey;
            }

            return defaultKey;
        }
    }

    public static class TDFReaderConfig {
        // Optional Map of Assertion Verification Keys
        AssertionVerificationKeys assertionVerificationKeys = new AssertionVerificationKeys();
        boolean disableAssertionVerification;
        KeyType sessionKeyType;
        Set<String> kasAllowlist;
        boolean ignoreKasAllowlist;
    }

    @SafeVarargs
    public static TDFReaderConfig newTDFReaderConfig(Consumer<TDFReaderConfig>... options) {
        TDFReaderConfig config = new TDFReaderConfig();
        config.disableAssertionVerification = false;
        config.sessionKeyType = null;
        config.kasAllowlist = new HashSet<>();
        for (Consumer<TDFReaderConfig> option : options) {
            option.accept(config);
        }
        return config;
    }

    public static Consumer<TDFReaderConfig> withAssertionVerificationKeys(
            AssertionVerificationKeys assertionVerificationKeys) {
        return (TDFReaderConfig config) -> config.assertionVerificationKeys = assertionVerificationKeys;
    }

    public static Consumer<TDFReaderConfig> withDisableAssertionVerification(boolean disable) {
        return (TDFReaderConfig config) -> config.disableAssertionVerification = disable;
    }

    /**
     * Explicitly selects the session encryption mechanism used when requesting a key rewrap from KAS.
     * When omitted from {@link #newTDFReaderConfig}, the SDK defaults to {@link KeyType#MLKEM1024Key}
     * with automatic fallback to {@link KeyType#RSA4096Key} if no ML-KEM provider is available or if
     * the KAS rejects the ML-KEM {@code clientPublicKey}. When specified explicitly, the SDK fails
     * closed and never falls back.
     *
     * @param keyType a supported session encryption mechanism ({@code rsa:2048}, {@code rsa:3072},
     *                {@code rsa:4096}, {@code ec:secp256r1}, {@code ec:secp384r1},
     *                {@code ec:secp521r1}, {@code mlkem:768}, or {@code mlkem:1024})
     * @throws IllegalArgumentException if {@code keyType} is {@code null} or not a supported session
     *                                  encryption mechanism
     */
    public static Consumer<TDFReaderConfig> withSessionEncryptionMechanism(KeyType keyType) {
        if (keyType == null) {
            throw new IllegalArgumentException("Session encryption mechanism cannot be null");
        }
        if (!KeyType.isSupportedSessionEncryptionMechanism(keyType)) {
            throw new IllegalArgumentException("Unsupported session encryption mechanism: " + keyType);
        }
        return (TDFReaderConfig config) -> config.sessionKeyType = keyType;
    }

    /**
     * @deprecated Use {@link #withSessionEncryptionMechanism(KeyType)} instead.
     */
    @SuppressWarnings({"java:S100", "java:S1133"}) // Retained for source and binary compatibility.
    @Deprecated(since = "0.21.0", forRemoval = false)
    public static Consumer<TDFReaderConfig> WithSessionKeyType(KeyType keyType) {
        return withSessionEncryptionMechanism(keyType);
    }
    public static Consumer<TDFReaderConfig> WithKasAllowlist(String... kasAllowlist) {
        return (TDFReaderConfig config) -> config.kasAllowlist = Arrays
                .stream(kasAllowlist)
                .map(Config::getKasAddress).collect(Collectors.toSet());
    }

    public static Consumer<TDFReaderConfig> withKasAllowlist(Set<String> kasAllowlist) {
        return (TDFReaderConfig config) -> {
            config.kasAllowlist = kasAllowlist;
        };
    }

    public static Consumer<TDFReaderConfig> WithIgnoreKasAllowlist(boolean ignore) {
        return (TDFReaderConfig config) -> config.ignoreKasAllowlist = ignore;
    }


    public static class TDFConfig {
        public Boolean autoconfigure;
        public int defaultSegmentSize;
        public boolean enableEncryption;
        public TDFFormat tdfFormat;
        public String tdfPublicKey;
        public String tdfPrivateKey;
        public String metaData;
        public IntegrityAlgorithm integrityAlgorithm;
        public IntegrityAlgorithm segmentIntegrityAlgorithm;
        public List<Autoconfigure.AttributeValueFQN> attributes;
        public List<Value> attributeValues;
        public List<KASInfo> kasInfoList;
        public List<io.opentdf.platform.sdk.AssertionConfig> assertionConfigList;
        public String mimeType;
        public List<Autoconfigure.KeySplitStep> splitPlan;
        public KeyType wrappingKeyType;
        public boolean hexEncodeRootAndSegmentHashes;
        public boolean renderVersionInfoInManifest;
        public boolean systemMetadataAssertion;

        public TDFConfig() {
            this.autoconfigure = true;
            this.defaultSegmentSize = DEFAULT_SEGMENT_SIZE;
            this.enableEncryption = true;
            this.tdfFormat = TDFFormat.JSONFormat;
            this.integrityAlgorithm = IntegrityAlgorithm.HS256;
            this.segmentIntegrityAlgorithm = IntegrityAlgorithm.GMAC;
            this.attributes = new ArrayList<>();
            this.kasInfoList = new ArrayList<>();
            this.assertionConfigList = new ArrayList<>();
            this.mimeType = DEFAULT_MIME_TYPE;
            this.splitPlan = new ArrayList<>();
            this.wrappingKeyType = KeyType.RSA2048Key;
            this.hexEncodeRootAndSegmentHashes = false;
            this.renderVersionInfoInManifest = true;
            this.systemMetadataAssertion = false;
        }
    }

    @SafeVarargs
    public static TDFConfig newTDFConfig(Consumer<TDFConfig>... options) {
        TDFConfig config = new TDFConfig();
        for (Consumer<TDFConfig> option : options) {
            option.accept(config);
        }
        return config;
    }

    public static Consumer<TDFConfig> withDataAttributes(String... attributes) throws AutoConfigureException {
        List<Autoconfigure.AttributeValueFQN> attrValFqns = new ArrayList<Autoconfigure.AttributeValueFQN>();
        for (String a : attributes) {
            Autoconfigure.AttributeValueFQN attrValFqn = new Autoconfigure.AttributeValueFQN(a);
            attrValFqns.add(attrValFqn);
        }
        return (TDFConfig config) -> {
            config.attributeValues = null;
            config.attributes.addAll(attrValFqns);
        };
    }

    public static Consumer<TDFConfig> withDataAttributeValues(String... attributes) throws AutoConfigureException {
        List<Autoconfigure.AttributeValueFQN> attrValFqns = new ArrayList<Autoconfigure.AttributeValueFQN>();
        for (String a : attributes) {
            Autoconfigure.AttributeValueFQN attrValFqn = new Autoconfigure.AttributeValueFQN(a);
            attrValFqns.add(attrValFqn);
        }
        return (TDFConfig config) -> {
            config.attributeValues = null;
            config.attributes.addAll(attrValFqns);
        };
    }

    // WithDataAttributeValues appends the given data attributes to the bound
    // policy.
    // Unlike `WithDataAttributes`, this will not trigger an attribute definition
    // lookup
    // during autoconfigure. That is, to use autoconfigure in an 'offline' context,
    // you must first store the relevant attribute information locally and load
    // it to the `CreateTDF` method with this option.
    public static Consumer<TDFConfig> withDataAttributeValues(Value... attributes) throws AutoConfigureException {
        List<Autoconfigure.AttributeValueFQN> attrValFqns = new ArrayList<Autoconfigure.AttributeValueFQN>();
        List<Value> attrVals = new ArrayList<Value>();
        for (Value a : attributes) {
            attrVals.add(a);
            AttributeValueFQN afqn = new Autoconfigure.AttributeValueFQN(a.getFqn());
            attrValFqns.add(afqn);
        }
        return (TDFConfig config) -> {
            config.attributes.addAll(attrValFqns);
            config.attributeValues.addAll(attrVals);
        };
    }

    public static Consumer<TDFConfig> withKasInformation(KASInfo... kasInfoList) {
        return (TDFConfig config) -> {
            Collections.addAll(config.kasInfoList, kasInfoList);
        };
    }

    /**
     * Deprecated since 9.1.0, will be removed. To produce key shares use
     * the key mapping feature
     */
    @Deprecated(since = "9.1.0", forRemoval = true)
    public static Consumer<TDFConfig> withSplitPlan(Autoconfigure.KeySplitStep... p) {
        return (TDFConfig config) -> {
            config.splitPlan = new ArrayList<>(Arrays.asList(p));
            config.autoconfigure = false;
        };
    }

    public static Consumer<TDFConfig> withAssertionConfig(io.opentdf.platform.sdk.AssertionConfig... assertionList) {
        return (TDFConfig config) -> {
            Collections.addAll(config.assertionConfigList, assertionList);
        };
    }

    public static Consumer<TDFConfig> withMetaData(String metaData) {
        return (TDFConfig config) -> config.metaData = metaData;
    }

    public static Consumer<TDFConfig> withSegmentSize(int size) {
        if (size > MAX_SEGMENT_SIZE) {
            throw new IllegalArgumentException("Segment size " + size + " exceeds the maximum " + MAX_SEGMENT_SIZE);
        } else if (size < MIN_SEGMENT_SIZE) {
            throw new IllegalArgumentException("Segment size " + size + " is under the minimum " + MIN_SEGMENT_SIZE);
        }

        return (TDFConfig config) -> config.defaultSegmentSize = size;
    }

    public static Consumer<TDFConfig> withAutoconfigure(boolean enable) {
        return (TDFConfig config) -> {
            config.autoconfigure = enable;
            config.splitPlan = null;
        };
    }

    // specify TDF version for TDF creation to target. Versions less than 4.3.0 will add a
    // layer of hex encoding to their segment hashes and will not include version information
    // in their manifests.
    public static Consumer<TDFConfig> withTargetMode(String targetVersion) {
        Version version = new Version(targetVersion == null ? "0.0.0" : targetVersion);
        return (TDFConfig config) -> {
            var legacyTDF = version.compareTo(new Version("4.3.0")) < 0;
            config.renderVersionInfoInManifest = !legacyTDF;
            config.hexEncodeRootAndSegmentHashes = legacyTDF;
        };
    }

    public static Consumer<TDFConfig> WithWrappingKeyAlg(KeyType    keyType) {
        return (TDFConfig config) -> config.wrappingKeyType = keyType;
    }

    // public static Consumer<TDFConfig> withDisableEncryption() {
    // return (TDFConfig config) -> config.enableEncryption = false;
    // }

    public static Consumer<TDFConfig> withMimeType(String mimeType) {
        return (TDFConfig config) -> config.mimeType = mimeType;
    }

    public static Consumer<TDFConfig> withSystemMetadataAssertion() {
        return (TDFConfig config) -> config.systemMetadataAssertion = true;
    }

    public static String getKasAddress(String kasURL) throws SDKException {
        // Prepend "https://" if no scheme is provided
        if (!kasURL.contains("://")) {
            kasURL = "https://" + kasURL;
        }

        URI uri;
        try {
            uri = new URI(kasURL);
        } catch (URISyntaxException e) {
            throw new SDKException("error constructing KAS url", e);
        }

        // Default to "https" if no scheme is provided
        String scheme = uri.getScheme();
        if (scheme == null) {
            scheme = "https";
        }

        // Default to port 443 if no port is provided
        int port = uri.getPort();
        if (port == -1) {
            port = 443;
        }

        // Reconstruct the URL with only the scheme, host, and port
        try {
            return new URI(scheme, null, uri.getHost(), port, null, null, null).toString();
        } catch (URISyntaxException e) {
            throw new SDKException("error creating KAS URL from host and port", e);
        }
    }
}
