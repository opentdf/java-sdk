package io.opentdf.platform.sdk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.Assert.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class ConfigTest {

    @Test
    void newTDFConfig_shouldCreateDefaultConfig() {
        Config.TDFConfig config = Config.newTDFConfig();
        assertEquals(Config.DEFAULT_SEGMENT_SIZE, config.defaultSegmentSize);
        assertTrue(config.enableEncryption);
        assertEquals(Config.TDFFormat.JSONFormat, config.tdfFormat);
        assertEquals(Config.IntegrityAlgorithm.HS256, config.integrityAlgorithm);
        assertEquals(Config.IntegrityAlgorithm.GMAC, config.segmentIntegrityAlgorithm);
        assertTrue(config.attributes.isEmpty());
        assertTrue(config.kasInfoList.isEmpty());
        assertTrue(config.renderVersionInfoInManifest);
        assertFalse(config.hexEncodeRootAndSegmentHashes);
    }

    @Test
    void withDataAttributes_shouldAddAttributes() throws AutoConfigureException {
        Config.TDFConfig config = Config.newTDFConfig(Config.withDataAttributes("https://example.com/attr/attr1/value/value1", "https://example.com/attr/attr2/value/value2"));
        assertEquals(2, config.attributes.size());
        assertTrue(config.attributes.contains(new Autoconfigure.AttributeValueFQN("https://example.com/attr/attr1/value/value1")));
        assertTrue(config.attributes.contains(new Autoconfigure.AttributeValueFQN("https://example.com/attr/attr2/value/value2")));
    }

    @Test
    void withKasInformation_shouldAddKasInfo() {
        Config.KASInfo kasInfo = new Config.KASInfo();
        kasInfo.URL = "http://example.com";
        kasInfo.PublicKey = "publicKey";
        kasInfo.KID = "r1";
        Config.TDFConfig config = Config.newTDFConfig(Config.withKasInformation(kasInfo));
        assertEquals(1, config.kasInfoList.size());
        assertEquals(kasInfo, config.kasInfoList.get(0));
    }

    @Test
    void withMetaData_shouldSetMetaData() {
        Config.TDFConfig config = Config.newTDFConfig(Config.withMetaData("metaData"));
        assertEquals("metaData", config.metaData);
    }

    @Test
    void withSegmentSize_shouldSetSegmentSize() {
        Config.TDFConfig config = Config.newTDFConfig(Config.withSegmentSize(Config.MIN_SEGMENT_SIZE));
        assertEquals(Config.MIN_SEGMENT_SIZE, config.defaultSegmentSize);
    }

    @Test
    void withSegmentSize_shouldIgnoreSegmentSize() {
        try {
            Config.withSegmentSize(1024);
            fail("Expected exception");
        } catch (IllegalArgumentException e) {
            // expected
        }
    }

    @Test
    void withCompatibilityModeShouldSetFieldsCorrectly() {
        Config.TDFConfig oldConfig = Config.newTDFConfig(Config.withTargetMode("1.0.1"));
        assertThat(oldConfig.renderVersionInfoInManifest).isFalse();
        assertThat(oldConfig.hexEncodeRootAndSegmentHashes).isTrue();

        Config.TDFConfig newConfig = Config.newTDFConfig(Config.withTargetMode("100.0.1"));
        assertThat(newConfig.renderVersionInfoInManifest).isTrue();
        assertThat(newConfig.hexEncodeRootAndSegmentHashes).isFalse();
    }


    @Test
    void withMimeType_shouldSetMimeType() {
        final String mimeType = "application/pdf";
        Config.TDFConfig config = Config.newTDFConfig(Config.withMimeType(mimeType));
        assertEquals(mimeType, config.mimeType);
    }

    @Test
    void newTDFReaderConfig_shouldDefaultSessionEncryptionMechanismToNull() {
        Config.TDFReaderConfig config = Config.newTDFReaderConfig();
        assertThat(config.sessionKeyType).isNull();
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {
            "RSA2048Key", "RSA3072Key", "RSA4096Key", "EC256Key", "EC384Key", "EC521Key", "MLKEM768Key", "MLKEM1024Key"
    })
    void withSessionEncryptionMechanism_shouldAcceptSupportedMechanisms(KeyType mechanism) {
        Config.TDFReaderConfig config = Config.newTDFReaderConfig(
                Config.withSessionEncryptionMechanism(mechanism));
        assertThat(config.sessionKeyType).isEqualTo(mechanism);
    }

    @Test
    void withSessionEncryptionMechanism_shouldRejectNull() {
        assertThatThrownBy(() -> Config.withSessionEncryptionMechanism(null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cannot be null");
    }

    @ParameterizedTest
    @EnumSource(value = KeyType.class, names = {
            "HybridXWingKey", "HybridSecp256r1MLKEM768Key", "HybridSecp384r1MLKEM1024Key"
    })
    void withSessionEncryptionMechanism_shouldRejectUnsupportedMechanisms(KeyType mechanism) {
        assertThatThrownBy(() -> Config.withSessionEncryptionMechanism(mechanism))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported session encryption mechanism");
    }

    @Test
    @SuppressWarnings("deprecation")
    void deprecatedWithSessionKeyType_shouldDelegateToWithSessionEncryptionMechanism() {
        Config.TDFReaderConfig config = Config.newTDFReaderConfig(
                Config.WithSessionKeyType(KeyType.RSA4096Key));
        assertThat(config.sessionKeyType).isEqualTo(KeyType.RSA4096Key);

        assertThatThrownBy(() -> Config.WithSessionKeyType(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Config.WithSessionKeyType(KeyType.HybridXWingKey))
                .isInstanceOf(IllegalArgumentException.class);
    }
}