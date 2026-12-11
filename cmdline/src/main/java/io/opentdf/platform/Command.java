package io.opentdf.platform;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonDeserializationContext;
import com.google.gson.JsonDeserializer;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.google.gson.reflect.TypeToken;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

import io.opentdf.platform.sdk.AssertionConfig;
import io.opentdf.platform.sdk.AutoConfigureException;
import io.opentdf.platform.sdk.Config;
import io.opentdf.platform.sdk.KeyType;
import io.opentdf.platform.sdk.SDK;
import io.opentdf.platform.sdk.SDKBuilder;
import io.opentdf.platform.sdk.SDKException;
import io.opentdf.platform.sdk.spi.KemProvider;
import io.opentdf.platform.sdk.spi.KemProviders;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.core.config.Configurator;
import picocli.CommandLine;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Option;
/**
 * Constants for the TDF command line tool.
 * These must be compile-time constants to appear in annotations.
 */
class Versions {
    // Version of the SDK, managed by release-please.
    public static final String SDK = "0.20.1"; // x-release-please-version

    // This sdk aims to support this version of the TDF spec; currently 4.3.0.
    public static final String TDF_SPEC = "4.3.0";
}

@CommandLine.Command(name = "tdf", subcommands = { HelpCommand.class,
        Command.Supports.class }, version = "{\"version\":\"" + Versions.SDK
                + "\",\"tdfSpecVersion\":\"" + Versions.TDF_SPEC + "\"}")
class Command {
    @Option(names = { "-V", "--version" }, versionHelp = true, description = "display version info")
    boolean versionInfoRequested;

    // Picocli injects the parsed command spec here so buildSDK() can raise
    // ParameterException with the right help context when required options
    // are missing for encrypt/decrypt/metadata (which all call buildSDK()).
    @CommandLine.Spec
    CommandLine.Model.CommandSpec spec;

    @CommandLine.Command(name = "supports", description = "Check if a feature is supported, or list all supported features")
    static class Supports implements Callable<Integer> {
        // Always-on capabilities of this build. There is no "known but
        // unsupported" feature here: anything not in this list is simply unrecognized.
        private static final List<String> STATIC_FEATURES = List.of("dpop", "dpop_nonce_challenge",
                "partial_decrypt", "http_range_source");

        // session-key-mlkem additionally requires a KemProvider that can generate
        // ML-KEM-768 and ML-KEM-1024 session keys (e.g. sdk-pqc-bc), which the
        // fips Maven profile excludes. Probe by generating one of each rather
        // than checking the registry: a provider can be registered for these
        // types yet only wrap and unwrap, since generateSessionKey defaults to
        // unsupported.
        private static List<String> features() {
            List<String> features = new ArrayList<>(STATIC_FEATURES);
            if (canGenerateSessionKey(KeyType.MLKEM768Key) && canGenerateSessionKey(KeyType.MLKEM1024Key)) {
                features.add("session-key-mlkem");
            }
            return features;
        }

        private static boolean canGenerateSessionKey(KeyType keyType) {
            KemProvider.KemSessionKey probe;
            try {
                probe = KemProviders.get(keyType).generateSessionKey(keyType);
            } catch (SDKException | UnsupportedOperationException e) {
                return false;
            }
            probe.close();
            return true;
        }

        @CommandLine.Parameters(index = "0", arity = "0..1", description = "Feature to check (e.g., dpop). Omit to list all supported features.")
        private String feature;

        @Option(names = "--json", description = "Output as a JSON object mapping feature name to supported (boolean)")
        private boolean json;

        @Override
        public Integer call() {
            List<String> features = features();
            if (feature == null) {
                printFeatures(features);
                return 0;
            }

            Optional<String> canonical = features.stream().filter(f -> f.equalsIgnoreCase(feature)).findFirst();
            if (json) {
                Map<String, Boolean> result = new LinkedHashMap<>();
                // Emit the canonical feature name for recognized features so casing is stable
                // for automation; echo the raw input only for unknown features.
                result.put(canonical.orElse(feature), canonical.isPresent());
                System.out.println(new Gson().toJson(result));
            }
            return canonical.isPresent() ? 0 : 1;
        }

        private void printFeatures(List<String> features) {
            if (json) {
                Map<String, Boolean> result = new LinkedHashMap<>();
                features.forEach(f -> result.put(f, true));
                System.out.println(new Gson().toJson(result));
            } else {
                features.forEach(System.out::println);
            }
        }
    }

    private static class AssertionKeyDeserializer implements JsonDeserializer<AssertionConfig.AssertionKey> {
        @Override
        public AssertionConfig.AssertionKey deserialize(JsonElement json, java.lang.reflect.Type typeOfT,
                JsonDeserializationContext context) throws JsonParseException {
            JsonObject jsonObject = json.getAsJsonObject();
            AssertionConfig.AssertionKey assertionKey = new AssertionConfig.AssertionKey(
                    AssertionConfig.AssertionKeyAlg.NotDefined, null);

            if (jsonObject.has("alg")) {
                assertionKey.alg = context.deserialize(jsonObject.get("alg"), AssertionConfig.AssertionKeyAlg.class);
            }
            if (jsonObject.has("key")) {
                assertionKey.key = context.deserialize(jsonObject.get("key"), Object.class);
            }
            if (jsonObject.has("jwk")) {
                try {
                    assertionKey.jwk = com.nimbusds.jose.jwk.JWK.parse(jsonObject.get("jwk").toString());
                } catch (ParseException e) {
                    throw new JsonParseException("Failed to parse jwk", e);
                }
            }
            if (jsonObject.has("x5c")) {
                assertionKey.x5c = context.deserialize(jsonObject.get("x5c"),
                        new TypeToken<List<com.nimbusds.jose.util.Base64>>() {
                        }.getType());
            }

            return assertionKey;
        }
    }

    private static Gson buildGson() {
        return new GsonBuilder()
                .registerTypeAdapter(AssertionConfig.AssertionKey.class, new AssertionKeyDeserializer())
                .create();
    }

    private static final String PRIVATE_KEY_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PRIVATE_KEY_FOOTER = "-----END PRIVATE KEY-----";
    private static final String PEM_HEADER = "-----BEGIN (.*)-----";
    private static final String PEM_FOOTER = "-----END (.*)-----";

    @Option(names = { "-v", "--verbose" }, scope = CommandLine.ScopeType.INHERIT, defaultValue = "false", description = "Enable verbose output including stack traces on error")
    void setVerbose(boolean verbose) {
        this.verbose = verbose;
        if (verbose) {
            var root = org.apache.logging.log4j.LogManager.getRootLogger();
            if (!root.getLevel().isLessSpecificThan(Level.DEBUG)) {
                Configurator.setRootLevel(Level.DEBUG);
            }
        }
    }
    boolean verbose;

    @Option(names = { "--client-secret" })
    private String clientSecret;

    @Option(names = { "-h", "--plaintext" }, defaultValue = "false")
    private boolean plaintext;

    @Option(names = { "-i", "--insecure" }, defaultValue = "false")
    private boolean insecure;

    @Option(names = { "--client-id" })
    private String clientId;

    @Option(names = { "-p", "--platform-endpoint" })
    private String platformEndpoint;

    private static Object correctKeyType(AssertionConfig.AssertionKeyAlg alg, Object key, boolean publicKey)
            throws RuntimeException {
        if (alg == AssertionConfig.AssertionKeyAlg.HS256) {
            if (key instanceof String) {
                key = ((String) key).getBytes(StandardCharsets.UTF_8);
                return key;
            } else if (key instanceof byte[]) {
                return key;
            } else {
                throw new RuntimeException("Unexpected type for assertion key");
            }
        } else if (alg == AssertionConfig.AssertionKeyAlg.RS256) {
            if (!(key instanceof String)) {
                throw new RuntimeException("Unexpected type for assertion key");
            }
            String pem = (String) key;
            String pemWithNewlines = pem.replace("\\n", "\n");
            if (publicKey) {
                String base64EncodedPem = pemWithNewlines
                        .replaceAll(PEM_HEADER, "")
                        .replaceAll(PEM_FOOTER, "")
                        .replaceAll("\\s", "")
                        .replaceAll("\r\n", "")
                        .replaceAll("\n", "")
                        .trim();
                byte[] decoded = Base64.getDecoder().decode(base64EncodedPem);
                X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);
                KeyFactory kf = null;
                try {
                    kf = KeyFactory.getInstance("RSA");
                } catch (NoSuchAlgorithmException e) {
                    throw new RuntimeException(e);
                }
                try {
                    return kf.generatePublic(spec);
                } catch (InvalidKeySpecException e) {
                    throw new RuntimeException(e);
                }
            } else {
                String privateKeyPEM = pemWithNewlines
                        .replace(PRIVATE_KEY_HEADER, "")
                        .replace(PRIVATE_KEY_FOOTER, "")
                        .replaceAll("\\s", ""); // remove whitespaces

                byte[] decoded = Base64.getDecoder().decode(privateKeyPEM);

                PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(decoded);
                KeyFactory kf = null;
                try {
                    kf = KeyFactory.getInstance("RSA");
                } catch (NoSuchAlgorithmException e) {
                    throw new RuntimeException(e);
                }
                try {
                    return kf.generatePrivate(spec);
                } catch (InvalidKeySpecException e) {
                    throw new RuntimeException(e);
                }
            }
        }
        return null;
    }

    @CommandLine.Command(name = "encrypt")
    void encrypt(
            @Option(names = { "-f", "--file" }, defaultValue = Option.NULL_VALUE) Optional<File> file,
            @Option(names = { "-k", "--kas-url" }, required = true, split = ",") List<String> kas,
            @Option(names = { "-m", "--metadata" }, defaultValue = Option.NULL_VALUE) Optional<String> metadata,
            // cant split on optional parameters
            @Option(names = { "-a", "--attr" }, defaultValue = Option.NULL_VALUE) Optional<String> attributes,
            @Option(names = { "-c",
                    "--autoconfigure" }, defaultValue = Option.NULL_VALUE) Optional<Boolean> autoconfigure,
            @Option(names = {
                    "--encap-key-type" }, defaultValue = Option.NULL_VALUE, description = "Preferred key access key wrap algorithm, one of ${COMPLETION-CANDIDATES}") Optional<KeyType> encapKeyType,
            @Option(names = { "--mime-type" }, defaultValue = Option.NULL_VALUE) Optional<String> mimeType,
            @Option(names = { "--with-assertions" }, defaultValue = Option.NULL_VALUE) Optional<String> assertion,
            @Option(names = { "--with-target-mode" }, defaultValue = Option.NULL_VALUE) Optional<String> targetMode)

            throws IOException, AutoConfigureException {

        var sdk = buildSDK();
        var kasInfos = kas.stream().map(k -> {
            var ki = new Config.KASInfo();
            ki.URL = k;
            return ki;
        }).toArray(Config.KASInfo[]::new);

        List<Consumer<Config.TDFConfig>> configs = new ArrayList<>();
        configs.add(Config.withKasInformation(kasInfos));
        metadata.map(Config::withMetaData).ifPresent(configs::add);
        configs.add(Config.withSystemMetadataAssertion());
        autoconfigure.map(Config::withAutoconfigure).ifPresent(configs::add);
        encapKeyType.map(Config::WithWrappingKeyAlg).ifPresent(configs::add);
        mimeType.map(Config::withMimeType).ifPresent(configs::add);

        if (assertion.isPresent()) {
            var assertionConfig = assertion.get();
            Gson gson = buildGson();

            AssertionConfig[] assertionConfigs;
            try {
                assertionConfigs = gson.fromJson(assertionConfig, AssertionConfig[].class);
            } catch (JsonSyntaxException e) {
                // try it as a file path
                try {
                    String fileJson = Files.readString(Paths.get(assertionConfig));
                    assertionConfigs = gson.fromJson(fileJson, AssertionConfig[].class);
                } catch (JsonSyntaxException e2) {
                    throw new RuntimeException("Failed to parse assertion from file, expects an list of assertions",
                            e2);
                } catch (Exception e3) {
                    throw new RuntimeException("Could not parse assertion as json string or path to file", e3);
                }
            }
            // iterate through the assertions and correct the key types
            for (int i = 0; i < assertionConfigs.length; i++) {
                AssertionConfig config = assertionConfigs[i];
                if (config.signingKey != null && config.signingKey.isDefined()) {
                    try {
                        Object correctedKey = correctKeyType(config.signingKey.alg, config.signingKey.key, false);
                        config.signingKey.key = correctedKey;
                    } catch (Exception e) {
                        throw new RuntimeException("Error with assertion signing key: " + e.getMessage(), e);
                    }
                }
                assertionConfigs[i] = config;
            }
            configs.add(Config.withAssertionConfig(assertionConfigs));
        }

        attributes.ifPresent(s -> configs.add(Config.withDataAttributes(s.split(","))));
        targetMode.map(Config::withTargetMode).ifPresent(configs::add);
        var tdfConfig = Config.newTDFConfig(configs.toArray(Consumer[]::new));
        try (var in = file.isEmpty() ? new BufferedInputStream(System.in) : new FileInputStream(file.get())) {
            try (var out = new BufferedOutputStream(System.out)) {
                sdk.createTDF(in, out, tdfConfig);
            }
        }
    }

    private SDK buildSDK() {
        // The picocli @Option annotations on platformEndpoint/clientId/clientSecret are
        // intentionally NOT marked required = true so that `tdf supports <feature>` can
        // run without credentials. Subcommands that actually build an SDK enforce them
        // here so the failure surfaces as a normal picocli ParameterException (exit 2)
        // rather than a deep SDK error.
        if (platformEndpoint == null || platformEndpoint.isEmpty()) {
            throw new CommandLine.ParameterException(spec.commandLine(),
                    "Missing required option: '--platform-endpoint=<platformEndpoint>'");
        }
        if (clientId == null || clientId.isEmpty()) {
            throw new CommandLine.ParameterException(spec.commandLine(),
                    "Missing required option: '--client-id=<clientId>'");
        }
        if (clientSecret == null || clientSecret.isEmpty()) {
            throw new CommandLine.ParameterException(spec.commandLine(),
                    "Missing required option: '--client-secret=<clientSecret>'");
        }

        SDKBuilder builder = new SDKBuilder();
        if (insecure) {
            builder.insecureSslFactory();
        }

        return builder.platformEndpoint(platformEndpoint)
                .clientSecret(clientId, clientSecret).useInsecurePlaintextConnection(plaintext)
                .build();
    }

    @CommandLine.Command(name = "decrypt")
    void decrypt(
            @Option(names = { "-f", "--file" }, required = true, description = "TDF file path, or an http(s):// URL read with range requests") String tdfFile,
            @Option(names = { "-o", "--output" }, defaultValue = Option.NULL_VALUE, description = "Write plaintext here, only on success (default: stdout)") Optional<Path> output,
            @Option(names = { "--offset" }, defaultValue = "0", description = "Plaintext byte offset to start decrypting from") long offset,
            @Option(names = { "--length" }, defaultValue = "-1", description = "Plaintext bytes to decrypt from --offset; negative decrypts to the end") long length,
            @Option(names = {
                    "--rewrap-key-type" }, defaultValue = Option.NULL_VALUE, description = "Preferred rewrap algorithm, one of ${COMPLETION-CANDIDATES}") Optional<KeyType> rewrapKeyType,
            @Option(names = {
                    "--with-assertion-verification-disabled" }, defaultValue = "false") boolean disableAssertionVerification,
            @Option(names = {
                    "--with-assertion-verification-keys" }, defaultValue = Option.NULL_VALUE, description = "JSON, or the "
                            + "path of a JSON file, giving the keys assertions are verified with: "
                            + "{\"keys\": {\"<assertion id>\": {\"alg\": \"RS256\", \"key\": \"<PEM public key>\"}}, "
                            + "\"defaultKey\": {\"alg\": \"HS256\", \"key\": \"<secret>\"}}. "
                            + "Each assertion uses its per-ID key, else the default key, else the payload key. "
                            + "A default key also applies to payload-key assertions, such as the system-metadata "
                            + "assertion this tool writes, so those fail verification; set per-ID keys instead.") Optional<String> assertionVerification,
            @Option(names = { "--kas-allowlist" }, defaultValue = Option.NULL_VALUE) Optional<String> kasAllowlistStr,
            @Option(names = {
                    "--ignore-kas-allowlist" }, defaultValue = Option.NULL_VALUE) Optional<Boolean> ignoreAllowlist)
            throws Exception {
        try (var sdk = buildSDK()) {
            var opts = new ArrayList<Consumer<Config.TDFReaderConfig>>();
            if (assertionVerification.isPresent()) {
                opts.add(Config.withAssertionVerificationKeys(
                        parseAssertionVerificationKeys(assertionVerification.get())));
            }

            if (disableAssertionVerification) {
                opts.add(Config.withDisableAssertionVerification(true));
            }
            rewrapKeyType.map(Config::WithSessionKeyType).ifPresent(opts::add);

            ignoreAllowlist.ifPresent(aBoolean -> opts.add(Config.WithIgnoreKasAllowlist(aBoolean)));
            kasAllowlistStr.ifPresent(s -> opts.add(Config.WithKasAllowlist(s.split(","))));

            var readerConfig = Config.newTDFReaderConfig(opts.toArray(new Consumer[0]));

            // Opened last: a bad --with-assertion-verification-keys should fail before the
            // TDF is touched, which over a URL means before any request goes out.
            try (var in = openTdf(sdk, tdfFile)) {
                var reader = sdk.loadTDF(in, readerConfig);
                writePlaintext(out -> reader.readPayload(out, offset, length), output);
            }
        }
    }

    /**
     * Reads the assertion verification keys, given as JSON or as the path of a JSON file:
     * <pre>
     * { "keys": { "&lt;assertion id&gt;": { "alg": "RS256", "key": "&lt;PEM public key&gt;" } },
     *   "defaultKey": { "alg": "HS256", "key": "&lt;secret&gt;" } }
     * </pre>
     * {@code DefaultKey} is accepted for {@code defaultKey}. An HS256 key is the UTF-8 bytes of
     * its string, and must not be PEM text; an RS256 key is a PEM public key.
     * <p>
     * Anything that cannot be used as configured is an error with
     * {@code reason=configuration-error}, never a key that silently goes missing: an unknown
     * top-level member, an {@code alg} other than {@code RS256} or {@code HS256}, or a key with
     * members but no {@code alg}. Only an absent, null or empty {@code defaultKey} means none.
     * <p>
     * A default key applies to every assertion without a per-ID key, including payload-key
     * assertions such as the {@code system-metadata} assertion this tool writes, so those fail
     * verification; use per-ID keys for files that carry them.
     */
    static Config.AssertionVerificationKeys parseAssertionVerificationKeys(String jsonOrPath) {
        JsonObject root = readKeysJson(jsonOrPath);
        var assertionVerificationKeys = new Config.AssertionVerificationKeys();
        String defaultKeyName = null;
        JsonElement defaultKey = null;
        for (Map.Entry<String, JsonElement> member : root.entrySet()) {
            switch (member.getKey()) {
                case "keys":
                    readPerIdKeys(member.getValue(), assertionVerificationKeys.keys);
                    break;
                case "defaultKey":
                case "DefaultKey":
                    if (defaultKeyName != null) {
                        throw keysFileError("both " + defaultKeyName + " and " + member.getKey() + " are given");
                    }
                    defaultKeyName = member.getKey();
                    defaultKey = member.getValue();
                    break;
                default:
                    throw keysFileError("unknown member \"" + member.getKey() + "\"");
            }
        }
        if (defaultKey != null && !defaultKey.isJsonNull()) {
            if (!defaultKey.isJsonObject()) {
                throw keysFileError("the default key is not an object");
            }
            if (defaultKey.getAsJsonObject().size() > 0) {
                assertionVerificationKeys.defaultKey = readKey(defaultKey.getAsJsonObject(), "default key");
            }
        }
        return assertionVerificationKeys;
    }

    private static JsonObject readKeysJson(String jsonOrPath) {
        JsonElement json;
        try {
            json = JsonParser.parseString(jsonOrPath);
        } catch (JsonParseException e) {
            json = null;
        }
        if (json == null || !json.isJsonObject()) {
            // try it as a file path
            String fileJson;
            try {
                fileJson = Files.readString(Paths.get(jsonOrPath));
            } catch (Exception e) {
                throw new RuntimeException(
                        "Could not parse assertion verification keys as json string or path to file", e);
            }
            try {
                json = JsonParser.parseString(fileJson);
            } catch (JsonParseException e) {
                throw new RuntimeException("Failed to parse assertion verification keys from file", e);
            }
            if (!json.isJsonObject()) {
                throw keysFileError("the keys file is not a JSON object");
            }
        }
        return json.getAsJsonObject();
    }

    private static void readPerIdKeys(JsonElement keys, Map<String, AssertionConfig.AssertionKey> into) {
        if (keys == null || keys.isJsonNull()) {
            return;
        }
        if (!keys.isJsonObject()) {
            throw keysFileError("keys is not an object");
        }
        for (Map.Entry<String, JsonElement> entry : keys.getAsJsonObject().entrySet()) {
            JsonElement key = entry.getValue();
            if (key.isJsonNull()) {
                // an empty entry, which the SDK rejects if it is selected; never a missing one,
                // which would leave the default key or the payload key to verify that assertion
                into.put(entry.getKey(), new AssertionConfig.AssertionKey(AssertionConfig.AssertionKeyAlg.NotDefined, null));
            } else if (key.isJsonObject()) {
                into.put(entry.getKey(), readKey(key.getAsJsonObject(), "assertion " + entry.getKey()));
            } else {
                throw keysFileError("the key for assertion " + entry.getKey() + " is not an object");
            }
        }
    }

    private static AssertionConfig.AssertionKey readKey(JsonObject json, String which) {
        JsonElement alg = json.get("alg");
        if (alg == null || alg.isJsonNull()) {
            if (json.entrySet().stream().anyMatch(member -> !member.getValue().isJsonNull())) {
                throw keysFileError("the " + which + " has no alg");
            }
            // nothing set: an empty per-ID entry, which the SDK rejects if it is selected
            return new AssertionConfig.AssertionKey(AssertionConfig.AssertionKeyAlg.NotDefined, null);
        }
        boolean supported = alg.isJsonPrimitive() && alg.getAsJsonPrimitive().isString()
                && ("RS256".equals(alg.getAsString()) || "HS256".equals(alg.getAsString()));
        if (!supported) {
            throw keysFileError("the " + which + " has an unsupported alg " + alg);
        }
        AssertionConfig.AssertionKey key;
        try {
            key = buildGson().fromJson(json, AssertionConfig.AssertionKey.class);
        } catch (JsonParseException e) {
            throw keysFileError("the " + which + " cannot be read: " + e.getMessage());
        }
        try {
            key.key = correctKeyType(key.alg, key.key, true);
        } catch (Exception e) {
            throw keysFileError("the " + which + " cannot be read: " + e.getMessage());
        }
        if (key.key instanceof byte[]
                && new String((byte[]) key.key, StandardCharsets.UTF_8).contains("-----BEGIN")) {
            throw keysFileError("the " + which + " is HS256 but holds PEM text");
        }
        return key;
    }

    private static IllegalArgumentException keysFileError(String detail) {
        return new IllegalArgumentException(
                "invalid assertion verification keys: reason=configuration-error: " + detail);
    }

    // With an output file, write to a sibling temp file and move it into place only on
    // success, so a failed decrypt (e.g. an offset past the end) leaves no file behind.
    private interface PlaintextWriter {
        void writeTo(OutputStream out) throws Exception;
    }

    private static void writePlaintext(PlaintextWriter plaintext, Optional<Path> output) throws Exception {
        if (output.isEmpty()) {
            try (var stdout = new BufferedOutputStream(System.out)) {
                plaintext.writeTo(stdout);
            }
            return;
        }
        Path target = output.get().toAbsolutePath();
        Path tmp = Files.createTempFile(target.getParent(), target.getFileName() + ".", ".tmp");
        try {
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(tmp))) {
                plaintext.writeTo(out);
            }
            moveIntoPlace(tmp, target);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    static void moveIntoPlace(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Opens the TDF named by {@code -f}: an {@code http(s)://} URL, read in place with range
     * requests, or anything else as a local file path.
     */
    private static SeekableByteChannel openTdf(SDK sdk, String tdfFile) throws IOException {
        if (tdfFile.startsWith("http://") || tdfFile.startsWith("https://")) {
            return HttpRangeChannel.open(sdk, URI.create(tdfFile));
        }
        return FileChannel.open(Path.of(tdfFile), StandardOpenOption.READ);
    }

    @CommandLine.Command(name = "metadata")
    void readMetadata(
            @Option(names = { "-f", "--file" }, required = true) Path tdfPath,
            @Option(names = { "--kas-allowlist" }, defaultValue = Option.NULL_VALUE) Optional<String> kasAllowlistStr,
            @Option(names = {
                    "--ignore-kas-allowlist" }, defaultValue = Option.NULL_VALUE) Optional<Boolean> ignoreAllowlist)
            throws IOException {
        var sdk = buildSDK();
        var opts = new ArrayList<Consumer<Config.TDFReaderConfig>>();
        try (var in = FileChannel.open(tdfPath, StandardOpenOption.READ)) {
            try (var stdout = new PrintWriter(System.out)) {

                ignoreAllowlist.map(Config::WithIgnoreKasAllowlist).ifPresent(opts::add);
                kasAllowlistStr.map(s -> s.split(",")).map(Config::WithKasAllowlist).ifPresent(opts::add);

                var readerConfig = Config.newTDFReaderConfig(opts.toArray(new Consumer[0]));
                var reader = sdk.loadTDF(in, readerConfig);
                stdout.write(reader.getMetadata() == null ? "" : reader.getMetadata());
            }
        }
    }
}
