package io.opentdf.platform;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import io.opentdf.platform.sdk.KeyType;

import static org.assertj.core.api.Assertions.assertThat;

class CommandTest {

    private final PrintStream originalOut = System.out;

    @AfterEach
    void restoreStdout() {
        System.setOut(originalOut);
    }

    private String captureStdout(Runnable action) {
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            action.run();
        } finally {
            System.setOut(originalOut);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }

    // session-key-mlkem is reported only when an ML-KEM KemProvider is on the
    // classpath: the default (non-fips) profile puts sdk-pqc-bc on cmdline's
    // runtime classpath, the fips profile leaves it off, and CI runs these
    // tests under fips. Probe for the provider class directly rather than via
    // KemProviders, so the expectation doesn't just mirror Supports' own check
    // (a provider jar whose ServiceLoader registration broke would still fail).
    private static final boolean MLKEM_PROVIDER_ON_CLASSPATH =
            isClassPresent("io.opentdf.platform.sdk.pqc.bc.BouncyCastleKemProvider");

    private static boolean isClassPresent(String className) {
        try {
            Class.forName(className, false, CommandTest.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    private static List<String> expectedFeatures() {
        List<String> features = new ArrayList<>(
                List.of("dpop", "dpop_nonce_challenge", "partial_decrypt", "http_range_source",
                        "session-key-rsa4096"));
        if (MLKEM_PROVIDER_ON_CLASSPATH) {
            features.add("session-key-mlkem");
            features.add("session-encryption-mechanism-default-mlkem");
        }
        return features;
    }

    @Test
    void supports_dpop_exits_0() {
        int code = new CommandLine(new Command()).execute("supports", "dpop");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void supports_dpop_nonce_challenge_exits_0() {
        int code = new CommandLine(new Command()).execute("supports", "dpop_nonce_challenge");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void supports_partial_decrypt_and_http_range_source_exit_0() {
        assertThat(new CommandLine(new Command()).execute("supports", "partial_decrypt")).isEqualTo(0);
        assertThat(new CommandLine(new Command()).execute("supports", "http_range_source")).isEqualTo(0);
    }

    @Test
    void supports_session_key_mlkem_exits_0_only_with_mlkem_provider() {
        int code = new CommandLine(new Command()).execute("supports", "session-key-mlkem");
        assertThat(code).isEqualTo(MLKEM_PROVIDER_ON_CLASSPATH ? 0 : 1);
    }

    @Test
    void supports_session_encryption_mechanism_default_mlkem_exits_0_only_with_mlkem_provider() {
        int code = new CommandLine(new Command()).execute("supports", "session-encryption-mechanism-default-mlkem");
        assertThat(code).isEqualTo(MLKEM_PROVIDER_ON_CLASSPATH ? 0 : 1);
    }

    @Test
    void supports_session_key_rsa4096_always_exits_0() {
        int code = new CommandLine(new Command()).execute("supports", "session-key-rsa4096");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void supports_unknown_feature_exits_1() {
        int code = new CommandLine(new Command()).execute("supports", "unknown_feature");
        assertThat(code).isEqualTo(1);
    }

    @Test
    void encrypt_withoutCredentials_failsWithMissingPlatformEndpoint() {
        StringWriter err = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setErr(new PrintWriter(err));

        int code = cli.execute("encrypt", "-k", "https://kas.example.com", "-f", "/dev/null");

        // Picocli exit code for ParameterException is USAGE (2).
        assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(err.toString()).contains("Missing required option: '--platform-endpoint=<platformEndpoint>'");
    }

    @Test
    void supports_withoutCredentials_stillExits0() {
        // Regression sentinel: tdf supports must not require --client-id/--client-secret/--platform-endpoint.
        int code = new CommandLine(new Command()).execute("supports", "dpop");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void verbose_flag_accepted_by_supports() {
        int code = new CommandLine(new Command()).execute("--verbose", "supports", "dpop");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void verbose_short_flag_accepted_by_supports() {
        int code = new CommandLine(new Command()).execute("-v", "supports", "dpop");
        assertThat(code).isEqualTo(0);
    }

    @Test
    void verbose_flag_sets_verbose_field() {
        var command = new Command();
        new CommandLine(command).parseArgs("--verbose", "supports", "dpop");
        assertThat(command.verbose).isTrue();
    }

    @Test
    void supports_noArgs_listsFeatures_exits0() {
        int[] code = new int[1];
        String out = captureStdout(() -> code[0] = new CommandLine(new Command()).execute("supports"));

        assertThat(code[0]).isEqualTo(0);
        assertThat(out.lines()).containsExactlyInAnyOrderElementsOf(expectedFeatures());
    }

    @Test
    void supports_noArgs_json_listsFeatures() {
        int[] code = new int[1];
        String out = captureStdout(() -> code[0] = new CommandLine(new Command()).execute("supports", "--json"));

        assertThat(code[0]).isEqualTo(0);
        String expected = "{\"dpop\":true,\"dpop_nonce_challenge\":true,"
                + "\"partial_decrypt\":true,\"http_range_source\":true,"
                + "\"session-key-rsa4096\":true"
                + (MLKEM_PROVIDER_ON_CLASSPATH
                        ? ",\"session-key-mlkem\":true,\"session-encryption-mechanism-default-mlkem\":true"
                        : "")
                + "}";
        assertThat(out.trim()).isEqualTo(expected);
    }

    @Test
    void supports_feature_json_true() {
        int[] code = new int[1];
        String out = captureStdout(() -> code[0] = new CommandLine(new Command()).execute("supports", "dpop", "--json"));

        assertThat(code[0]).isEqualTo(0);
        assertThat(out.trim()).isEqualTo("{\"dpop\":true}");
    }

    @Test
    void supports_feature_json_emitsCanonicalName() {
        // A recognized feature given with non-canonical casing must serialize under the
        // canonical key so JSON output is stable for automation.
        int[] code = new int[1];
        String out = captureStdout(() -> code[0] = new CommandLine(new Command()).execute("supports", "DPoP", "--json"));

        assertThat(code[0]).isEqualTo(0);
        assertThat(out.trim()).isEqualTo("{\"dpop\":true}");
    }

    @Test
    void supports_unknownFeature_json_false() {
        int[] code = new int[1];
        String out = captureStdout(
                () -> code[0] = new CommandLine(new Command()).execute("supports", "unknown_feature", "--json"));

        assertThat(code[0]).isEqualTo(1);
        assertThat(out.trim()).isEqualTo("{\"unknown_feature\":false}");
    }

    @Test
    void moveIntoPlaceFallsBackWhenAtomicMoveIsUnsupported(@TempDir Path tempDir) throws Exception {
        Path source = Files.writeString(tempDir.resolve("plaintext.tmp"), "plaintext");
        Path archive = tempDir.resolve("output.zip");

        try (var zip = FileSystems.newFileSystem(
                URI.create("jar:" + archive.toUri()), Map.of("create", "true"))) {
            Path target = zip.getPath("/plaintext.txt");

            Command.moveIntoPlace(source, target);

            assertThat(Files.readString(target)).isEqualTo("plaintext");
            assertThat(source).doesNotExist();
        }
    }

    @Test
    void decrypt_sessionEncryptionMechanism_parsesWithoutDeprecationWarning() {
        for (String mechanism : List.of(
                "rsa:2048", "rsa:3072", "rsa:4096",
                "ec:secp256r1", "ec:secp384r1", "ec:secp521r1",
                "mlkem:768", "mlkem:1024")) {
            StringWriter cliErr = new StringWriter();
            CommandLine cli = new CommandLine(new Command());
            cli.setErr(new PrintWriter(cliErr));

            int code = cli.execute("decrypt", "-f", "/dev/null", "--session-encryption-mechanism", mechanism);

            // Option parses and validates cleanly, then reaches buildSDK() credential check.
            assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
            assertThat(cliErr.toString())
                    .contains("Missing required option: '--platform-endpoint=<platformEndpoint>'")
                    .doesNotContain("deprecated");
        }
    }

    @Test
    void decrypt_deprecatedRewrapKeyType_emitsWarningToStderr() {
        StringWriter cliErr = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setErr(new PrintWriter(cliErr));

        int code = cli.execute("decrypt", "-f", "/dev/null", "--rewrap-key-type", "rsa:2048");

        assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(cliErr.toString())
                .contains("Missing required option: '--platform-endpoint=<platformEndpoint>'")
                .contains("--rewrap-key-type is deprecated")
                .contains("--session-encryption-mechanism");
    }

    @Test
    void decrypt_deprecatedRewrapKeyType_rejectsUnsupportedMechanismWithUsageError() {
        StringWriter cliErr = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setErr(new PrintWriter(cliErr));

        int code = cli.execute("decrypt", "-f", "/dev/null", "--rewrap-key-type", "hpqt:xwing");

        assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(cliErr.toString())
                .contains("--rewrap-key-type is deprecated")
                .contains("Unsupported session encryption mechanism: hpqt:xwing");
    }

    @Test
    void decrypt_helpShowsCanonicalFlagAndHidesDeprecatedAlias() {
        StringWriter cliOut = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setOut(new PrintWriter(cliOut));

        int code = cli.execute("help", "decrypt");

        assertThat(code).isEqualTo(0);
        assertThat(cliOut.toString())
                .contains("--session-encryption-mechanism")
                .doesNotContain("--rewrap-key-type");
    }

    @Test
    void decrypt_bothSessionEncryptionMechanismAndRewrapKeyType_failsWithUsageError() {
        StringWriter cliErr = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setErr(new PrintWriter(cliErr));

        int code = cli.execute("decrypt", "-f", "/dev/null",
                "--session-encryption-mechanism", "rsa:4096",
                "--rewrap-key-type", "rsa:2048");

        assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(cliErr.toString())
                .contains("Cannot specify both --session-encryption-mechanism and --rewrap-key-type");
    }

    @Test
    void decrypt_unsupportedHybridMechanism_failsWithUsageError() {
        StringWriter cliErr = new StringWriter();
        CommandLine cli = new CommandLine(new Command());
        cli.setErr(new PrintWriter(cliErr));

        int code = cli.execute("decrypt", "-f", "/dev/null",
                "--session-encryption-mechanism", "hpqt:xwing");

        assertThat(code).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(cliErr.toString()).contains("Unsupported session encryption mechanism: hpqt:xwing");
    }

    @Test
    void resolveSessionEncryptionMechanism_handlesOmittedAndExplicitMechanism() {
        CommandLine cli = new CommandLine(new Command());
        assertThat(Command.resolveSessionEncryptionMechanism(cli, Optional.empty(), Optional.empty())).isEmpty();
        assertThat(Command.resolveSessionEncryptionMechanism(
                cli, Optional.of(KeyType.MLKEM1024Key), Optional.empty())).isPresent();
    }

}
