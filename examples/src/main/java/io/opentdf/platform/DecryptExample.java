package io.opentdf.platform;

import io.opentdf.platform.sdk.*;
import java.nio.file.StandardOpenOption;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.Paths;
import com.nimbusds.jose.JOSEException;
import java.io.IOException;
import java.net.URISyntaxException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.concurrent.ExecutionException;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import org.apache.commons.cli.*;
import org.apache.commons.codec.DecoderException;

public class DecryptExample {
    public static void main(String[] args) throws IOException, ParseException {

        // Create Options object
        Options options = new Options();

        // Add session encryption mechanism option (and deprecated alias)
        options.addOption(Option.builder("A")
                .longOpt("session-encryption-mechanism")
                .hasArg()
                .desc("Session encryption mechanism for KAS rewrap (e.g. mlkem:1024, rsa:4096)")
                .build());
        options.addOption(Option.builder()
                .longOpt("rewrap-encapsulation-algorithm")
                .hasArg()
                .desc("Deprecated alias for --session-encryption-mechanism")
                .build());

        // Parse command line arguments
        CommandLineParser parser = new DefaultParser();
        CommandLine cmd = parser.parse(options, args);

        // Get the session encryption mechanism (omitted delegates to SDK default)
        String sessionEncryptionMechanism = cmd.getOptionValue("session-encryption-mechanism");
        String legacyAlgorithm = cmd.getOptionValue("rewrap-encapsulation-algorithm");
        if (sessionEncryptionMechanism != null && legacyAlgorithm != null) {
            throw new IllegalArgumentException(
                    "Cannot specify both --session-encryption-mechanism and --rewrap-encapsulation-algorithm");
        }
        if (legacyAlgorithm != null) {
            System.err.println(
                    "Warning: --rewrap-encapsulation-algorithm is deprecated; use --session-encryption-mechanism instead.");
            sessionEncryptionMechanism = legacyAlgorithm;
        }

        Config.TDFReaderConfig readerConfig = sessionEncryptionMechanism != null
                ? Config.newTDFReaderConfig(Config.withSessionEncryptionMechanism(
                        KeyType.fromString(sessionEncryptionMechanism.toLowerCase())))
                : Config.newTDFReaderConfig();

        String clientId = "opentdf";
        String clientSecret = "secret";
        String platformEndpoint = "localhost:8080";

        SDKBuilder builder = new SDKBuilder();
        SDK sdk = builder.platformEndpoint(platformEndpoint)
                .clientSecret(clientId, clientSecret).useInsecurePlaintextConnection(true)
                .build();

        Path path = Paths.get("my.ciphertext");
        try (var in = FileChannel.open(path, StandardOpenOption.READ)) {
            var reader = sdk.loadTDF(in, readerConfig);
            reader.readPayload(System.out);
        }

        // Print the session encryption mechanism
        System.out.println("Session Encryption Mechanism: "
                + (sessionEncryptionMechanism != null ? sessionEncryptionMechanism : "default"));
    }
}