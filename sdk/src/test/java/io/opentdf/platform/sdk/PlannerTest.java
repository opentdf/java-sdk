package io.opentdf.platform.sdk;

import com.google.protobuf.ListValue;
import com.google.protobuf.NullValue;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import io.opentdf.platform.policy.Algorithm;
import io.opentdf.platform.policy.Attribute;
import io.opentdf.platform.policy.AttributeRuleTypeEnum;
import io.opentdf.platform.policy.SimpleKasKey;
import io.opentdf.platform.policy.SimpleKasPublicKey;
import io.opentdf.platform.wellknownconfiguration.GetWellKnownConfigurationResponse;
import io.opentdf.platform.wellknownconfiguration.WellKnownServiceClientInterface;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PlannerTest {

    @ParameterizedTest
    @CsvSource({
            "rsa:2048, ALGORITHM_RSA_2048",
            "rsa:4096, ALGORITHM_RSA_4096",
            "ec:secp256r1, ALGORITHM_EC_P256",
            "ec:secp384r1, ALGORITHM_EC_P384",
            "ec:secp521r1, ALGORITHM_EC_P521",
            "hpqt:xwing, ALGORITHM_HPQT_XWING",
            "hpqt:secp256r1-mlkem768, ALGORITHM_HPQT_SECP256R1_MLKEM768",
            "hpqt:secp384r1-mlkem1024, ALGORITHM_HPQT_SECP384R1_MLKEM1024",
            "mlkem:768, ALGORITHM_MLKEM_768",
            "mlkem:1024, ALGORITHM_MLKEM_1024"
    })
    void fetchBaseKeyFromStructuredConfiguration(String wireAlgorithm, Algorithm expectedAlgorithm) {
        var wellknownService = wellknownService(baseKeyConfiguration(structuredBaseKey(wireAlgorithm)));

        var baseKey = Planner.fetchBaseKey(wellknownService);

        assertThat(baseKey).isPresent();
        var simpleKasKey = baseKey.get();
        assertThat(simpleKasKey.getKasUri()).isEqualTo("https://example.com/base_key");
        assertThat(simpleKasKey.getPublicKey().getAlgorithm()).isEqualTo(expectedAlgorithm);
        assertThat(simpleKasKey.getPublicKey().getKid()).isEqualTo("thekid");
        assertThat(simpleKasKey.getPublicKey().getPem()).isEqualTo("thepem");
    }

    @Test
    void fetchBaseKeyWithNoBaseKey() {
        assertThat(Planner.fetchBaseKey(wellknownService(Struct.getDefaultInstance()))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"kas_uri", "public_key", "public_key.algorithm", "public_key.kid", "public_key.pem"})
    void fetchBaseKeyWithMissingRequiredField(String field) {
        var baseKey = replaceBaseKeyField(structuredBaseKey("rsa:2048"), field, null);

        assertThat(Planner.fetchBaseKey(wellknownService(baseKeyConfiguration(baseKey)))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"kas_uri", "public_key", "public_key.algorithm", "public_key.kid", "public_key.pem"})
    void fetchBaseKeyWithWrongRequiredFieldType(String field) {
        var baseKey = replaceBaseKeyField(structuredBaseKey("rsa:2048"), field,
                Value.newBuilder().setNumberValue(123).build());

        assertThat(Planner.fetchBaseKey(wellknownService(baseKeyConfiguration(baseKey)))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"kas_uri", "public_key.algorithm", "public_key.kid", "public_key.pem"})
    void fetchBaseKeyWithBlankRequiredField(String field) {
        var baseKey = replaceBaseKeyField(structuredBaseKey("rsa:2048"), field,
                Value.newBuilder().setStringValue(" ").build());

        assertThat(Planner.fetchBaseKey(wellknownService(baseKeyConfiguration(baseKey)))).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("invalidBaseKeyValues")
    void fetchBaseKeyWithWrongValueType(Value baseKey) {
        var configuration = Struct.newBuilder().putFields("base_key", baseKey).build();

        assertThat(Planner.fetchBaseKey(wellknownService(configuration))).isEmpty();
    }

    private static Stream<Value> invalidBaseKeyValues() {
        return Stream.of(
                Value.getDefaultInstance(),
                Value.newBuilder().setNullValue(NullValue.NULL_VALUE).build(),
                Value.newBuilder().setNumberValue(123).build(),
                Value.newBuilder().setBoolValue(true).build(),
                Value.newBuilder().setListValue(ListValue.getDefaultInstance()).build(),
                Value.newBuilder().setStringValue("{\"kas_uri\":\"https://example.com/base_key\","
                        + "\"public_key\":{\"algorithm\":\"rsa:2048\",\"kid\":\"thekid\",\"pem\":\"thepem\"}}")
                        .build());
    }

    @ParameterizedTest
    @ValueSource(strings = {"rsa:1024", "unknown", "ALGORITHM_RSA_2048", "ALGORITHM_UNSPECIFIED", "UNRECOGNIZED"})
    void fetchBaseKeyRejectsUnsupportedAlgorithm(String algorithm) {
        var wellknownService = wellknownService(baseKeyConfiguration(structuredBaseKey(algorithm)));

        assertThat(Planner.fetchBaseKey(wellknownService)).isEmpty();
    }

    @Test
    void autoconfigureFailsWithoutBaseKeyOrDefaultKasForUnmappedAttribute() {
        var kas = Mockito.mock(SDK.KAS.class);
        var services = new FakeServicesBuilder()
                .setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas)
                .build();
        var planner = new Planner(configWithUnmappedAttribute(), services, Autoconfigure::createGranter);

        assertThatThrownBy(planner::getSplits)
                .isInstanceOf(AutoConfigureException.class)
                .hasMessage("no default KAS specified; required for grantless plans");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"rsa:2048", "rsa:4096", "ec:secp256r1", "ec:secp384r1", "ec:secp521r1"})
    void autoconfigureWrapsWithDiscoveredBaseKeyWithoutCallingKas(String wireAlgorithm) {
        var wellknownService = wellknownService(baseKeyConfiguration(structuredBaseKey(wireAlgorithm)));
        var kas = Mockito.mock(SDK.KAS.class);
        // KAS's default key for the algorithm differs from the base key (GAT-2345: swe-rsa-2048 vs r2)
        var kasDefaultKey = new Config.KASInfo();
        kasDefaultKey.URL = "https://example.com/base_key";
        kasDefaultKey.KID = "kas-default-kid";
        kasDefaultKey.Algorithm = wireAlgorithm;
        kasDefaultKey.PublicKey = "kas-default-pem";
        Mockito.when(kas.getPublicKey(Mockito.any())).thenReturn(kasDefaultKey);
        var services = new FakeServicesBuilder().setWellknownService(wellknownService).setKas(kas).build();
        var config = configWithUnmappedAttribute();
        // A different configured default makes loss of the base key's algorithm observable.
        config.wrappingKeyType = KeyType.RSA2048Key;
        var planner = new Planner(config, services, Autoconfigure::createGranter);

        var splits = planner.getSplits();

        Assertions.assertThat(splits).containsOnlyKeys("");
        Assertions.assertThat(splits.get("")).hasSize(1);
        var key = splits.get("").get(0);
        assertThat(key.URL).isEqualTo("https://example.com/base_key");
        assertThat(key.KID).isEqualTo("thekid");
        assertThat(key.PublicKey).isEqualTo("thepem");
        // the round trip through Algorithm and back must give a string createKeyAccess can parse
        assertThat(key.Algorithm).isEqualTo(wireAlgorithm);
        assertThat(KeyType.fromString(key.Algorithm)).hasToString(wireAlgorithm);
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
        Mockito.verify(wellknownService).getWellKnownConfigurationBlocking(Mockito.any(), Mockito.anyMap());
    }

    @Test
    void resolveKeysUsesBaseKeyForMatchingSplit() {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = new Config.TDFConfig();
        config.wrappingKeyType = KeyType.RSA2048Key;
        var planner = plannerWithKas(config, kas);
        var plan = List.of(new Autoconfigure.KeySplitTemplate(
                "https://example.com/base_key", "", "thekid", KeyType.EC256Key));

        Map<String, List<Config.KASInfo>> resolved = planner.resolveKeys(plan, baseKey());

        Assertions.assertThat(resolved).containsOnlyKeys("");
        Assertions.assertThat(resolved.get("")).hasSize(1);
        var kasInfo = resolved.get("").get(0);
        Assertions.assertThat(kasInfo.URL).isEqualTo("https://example.com/base_key");
        Assertions.assertThat(kasInfo.KID).isEqualTo("thekid");
        Assertions.assertThat(kasInfo.PublicKey).isEqualTo("thepem");
        Assertions.assertThat(kasInfo.Algorithm).isEqualTo("ec:secp256r1");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @CsvSource({
            "https://example.com/base_key, mapped-kid",
            "https://example.com/base_key, ",
            "https://other.example.com, thekid"
    })
    void resolveKeysUsesKasForNonBaseKeySplit(String kasUrl, String kid) {
        var kas = Mockito.mock(SDK.KAS.class);
        Mockito.when(kas.getPublicKey(Mockito.any())).thenAnswer(invocation -> {
            Config.KASInfo req = invocation.getArgument(0);
            var ret = new Config.KASInfo();
            ret.URL = req.URL;
            ret.KID = req.KID == null ? "kas-default-kid" : req.KID;
            ret.Algorithm = req.Algorithm;
            ret.PublicKey = "kas-pem";
            return ret;
        });
        var config = new Config.TDFConfig();
        config.wrappingKeyType = KeyType.RSA2048Key;
        var planner = plannerWithKas(config, kas);
        var plan = List.of(new Autoconfigure.KeySplitTemplate(kasUrl, "split1", kid, null));

        Map<String, List<Config.KASInfo>> resolved = planner.resolveKeys(plan, baseKey());

        var request = ArgumentCaptor.forClass(Config.KASInfo.class);
        Mockito.verify(kas).getPublicKey(request.capture());
        Assertions.assertThat(request.getValue().URL).isEqualTo(kasUrl);
        Assertions.assertThat(request.getValue().KID).isEqualTo(kid);

        Assertions.assertThat(resolved).containsOnlyKeys("split1");
        var kasInfo = resolved.get("split1").get(0);
        Assertions.assertThat(kasInfo.PublicKey).isEqualTo("kas-pem");
        Assertions.assertThat(kasInfo.PublicKey).isNotEqualTo("thepem");
    }

    @Test
    void resolveKeysUsesBaseKeyWhenSeededEntryHasDifferentKid() {
        var kas = Mockito.mock(SDK.KAS.class);
        var stale = new Config.KASInfo();
        stale.URL = "https://example.com/base_key";
        stale.KID = "old-kid";
        stale.Algorithm = "ec:secp256r1";
        stale.PublicKey = "old-pem";
        var config = new Config.TDFConfig();
        config.kasInfoList.add(stale);
        var planner = plannerWithKas(config, kas);
        var plan = List.of(new Autoconfigure.KeySplitTemplate(
                "https://example.com/base_key", "", "thekid", KeyType.EC256Key));

        Map<String, List<Config.KASInfo>> resolved = planner.resolveKeys(plan, baseKey());

        var kasInfo = resolved.get("").get(0);
        Assertions.assertThat(kasInfo.KID).isEqualTo("thekid");
        Assertions.assertThat(kasInfo.PublicKey).isEqualTo("thepem");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    private static SimpleKasKey baseKey() {
        return SimpleKasKey.newBuilder()
                .setKasUri("https://example.com/base_key")
                .setPublicKey(SimpleKasPublicKey.newBuilder()
                        .setKid("thekid")
                        .setAlgorithm(Algorithm.ALGORITHM_EC_P256)
                        .setPem("thepem")
                        .build())
                .build();
    }

    private static Planner plannerWithKas(Config.TDFConfig config, SDK.KAS kas) {
        return new Planner(config, new FakeServicesBuilder().setKas(kas).build(),
                (ignore1, ignored2) -> { throw new IllegalArgumentException("no granter needed"); });
    }

    private static Config.TDFConfig configWithUnmappedAttribute() {
        var attribute = Attribute.newBuilder()
                .setFqn("https://example.com/attr/classification")
                .setRule(AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
                .build();
        var value = io.opentdf.platform.policy.Value.newBuilder()
                .setFqn("https://example.com/attr/classification/value/internal")
                .setValue("internal")
                .setAttribute(attribute)
                .build();
        var config = new Config.TDFConfig();
        config.autoconfigure = true;
        config.attributeValues = List.of(value);
        return config;
    }

    private static WellKnownServiceClientInterface wellknownService(Struct configuration) {
        var service = Mockito.mock(WellKnownServiceClientInterface.class);
        var response = GetWellKnownConfigurationResponse.newBuilder().setConfiguration(configuration).build();
        Mockito.when(service.getWellKnownConfigurationBlocking(Mockito.any(), Mockito.anyMap()))
                .thenReturn(TestUtil.successfulUnaryCall(response));
        return service;
    }

    private static Struct baseKeyConfiguration(Struct baseKey) {
        return Struct.newBuilder()
                .putFields("base_key", Value.newBuilder().setStructValue(baseKey).build())
                .build();
    }

    private static Struct structuredBaseKey(String algorithm) {
        var publicKey = Struct.newBuilder()
                .putFields("algorithm", Value.newBuilder().setStringValue(algorithm).build())
                .putFields("kid", Value.newBuilder().setStringValue("thekid").build())
                .putFields("pem", Value.newBuilder().setStringValue("thepem").build())
                .build();
        return Struct.newBuilder()
                .putFields("kas_uri", Value.newBuilder().setStringValue("https://example.com/base_key").build())
                .putFields("public_key", Value.newBuilder().setStructValue(publicKey).build())
                .build();
    }

    /** Replaces a top-level or nested public-key field; a null replacement removes the field. */
    private static Struct replaceBaseKeyField(Struct baseKey, String field, Value replacement) {
        var builder = baseKey.toBuilder();
        if (field.startsWith("public_key.")) {
            var publicKey = baseKey.getFieldsOrThrow("public_key").getStructValue().toBuilder();
            var name = field.substring("public_key.".length());
            if (replacement == null) {
                publicKey.removeFields(name);
            } else {
                publicKey.putFields(name, replacement);
            }
            builder.putFields("public_key", Value.newBuilder().setStructValue(publicKey).build());
        } else if (replacement == null) {
            builder.removeFields(field);
        } else {
            builder.putFields(field, replacement);
        }
        return builder.build();
    }

    @Test
    void generatePlanFromProvidedKases() {
        var kas1 = new Config.KASInfo();
        kas1.URL = "https://kas1.example.com";
        kas1.KID = "kid1";

        var kas2 = new Config.KASInfo();
        kas2.URL = "https://kas2.example.com";
        kas2.KID = "kid2";
        kas2.Algorithm = "ec:secp256r1";

        var tdfConfig = new Config.TDFConfig();
        tdfConfig.kasInfoList.add(kas1);
        tdfConfig.kasInfoList.add(kas2);

        var planner = new Planner(tdfConfig, new FakeServicesBuilder().build(), (ignore1, ignored2) -> { throw new IllegalArgumentException("no granter needed"); });
        List<Autoconfigure.KeySplitTemplate> splitPlan = planner.generatePlanFromProvidedKases(tdfConfig.kasInfoList);

        assertThat(splitPlan).asList().hasSize(2);
        assertThat(splitPlan.get(0).kas).isEqualTo("https://kas1.example.com");
        assertThat(splitPlan.get(0).kid).isEqualTo("kid1");
        assertThat(splitPlan.get(0).keyType).isNull();

        assertThat(splitPlan.get(1).kas).isEqualTo("https://kas2.example.com");
        assertThat(splitPlan.get(1).kid).isEqualTo("kid2");
        assertThat(splitPlan.get(1).keyType).isEqualTo(KeyType.EC256Key);

        assertThat(splitPlan.get(0).splitID).isNotEqualTo(splitPlan.get(1).splitID);
    }

    @Test
    void testFillingInKeysWithAutoConfigure() {
        var kas = Mockito.mock(SDK.KAS.class);
        Mockito.when(kas.getPublicKey(Mockito.any())).thenAnswer(invocation -> {
                Config.KASInfo kasInfo = invocation.getArgument(0, Config.KASInfo.class);
                var ret = new Config.KASInfo();
                ret.URL = kasInfo.URL;
                if (Objects.equals(kasInfo.URL, "https://kas1.example.com")) {
                    ret.PublicKey = "pem1";
                    ret.Algorithm = "rsa:2048";
                    ret.KID = "kid1";
                } else if (Objects.equals(kasInfo.URL, "https://kas2.example.com")) {
                    ret.PublicKey = "pem2";
                    ret.Algorithm = "ec:secp256r1";
                    ret.KID = "kid2";
                } else if (Objects.equals(kasInfo.URL, "https://kas3.example.com")) {
                    ret.PublicKey = "pem3";
                    ret.Algorithm = "ec:secp384r1";
                    ret.KID = "kid3";
                    assertThat(kasInfo.Algorithm).isEqualTo("ec:secp384r1");
                } else {
                    throw new IllegalArgumentException("Unexpected KAS URL: " + kasInfo.URL);
                }
                return ret;
        });
        var tdfConfig = new Config.TDFConfig();
        tdfConfig.autoconfigure = true;
        tdfConfig.wrappingKeyType = KeyType.RSA2048Key;
        tdfConfig.kasInfoList = List.of(
                new Config.KASInfo() {{
                    URL = "https://kas4.example.com";
                    KID = "kid4";
                    Algorithm = "ec:secp384r1";
                    PublicKey = "pem4";
                }}
        );
        var planner = new Planner(tdfConfig, new FakeServicesBuilder().setKas(kas).build(), (ignore1, ignored2) ->  { throw new IllegalArgumentException("no granter needed"); });
        var plan = List.of(
                new Autoconfigure.KeySplitTemplate("https://kas1.example.com", "split1", null, null),
                new Autoconfigure.KeySplitTemplate("https://kas4.example.com", "split1", "kid4", null),
                new Autoconfigure.KeySplitTemplate("https://kas2.example.com", "split2", "kid2", null),
                new Autoconfigure.KeySplitTemplate("https://kas3.example.com", "split2", null, KeyType.EC384Key)
        );
        Map<String, List<Config.KASInfo>> filledInPlan = planner.resolveKeys(plan, null);
        assertThat(filledInPlan.keySet().stream().collect(Collectors.toList())).asList().containsExactlyInAnyOrder("split1", "split2");
        assertThat(filledInPlan.get("split1")).asList().hasSize(2);
        var kasInfo1 = filledInPlan.get("split1").stream().filter(k -> "kid1".equals(k.KID)).findFirst().get();
        assertThat(kasInfo1.URL).isEqualTo("https://kas1.example.com");
        assertThat(kasInfo1.Algorithm).isEqualTo("rsa:2048");
        assertThat(kasInfo1.PublicKey).isEqualTo("pem1");
        var kasInfo4 = filledInPlan.get("split1").stream().filter(k -> "kid4".equals(k.KID)).findFirst().get();
        assertThat(kasInfo4.URL).isEqualTo("https://kas4.example.com");
        assertThat(kasInfo4.Algorithm).isEqualTo("ec:secp384r1");
        assertThat(kasInfo4.PublicKey).isEqualTo("pem4");

        assertThat(filledInPlan.get("split2")).asList().hasSize(2);
        var kasInfo2 = filledInPlan.get("split2").stream().filter(kasInfo -> "kid2".equals(kasInfo.KID)).findFirst().get();
        assertThat(kasInfo2.URL).isEqualTo("https://kas2.example.com");
        assertThat(kasInfo2.Algorithm).isEqualTo("ec:secp256r1");
        assertThat(kasInfo2.PublicKey).isEqualTo("pem2");
        var kasInfo3 = filledInPlan.get("split2").stream().filter(kasInfo -> "kid3".equals(kasInfo.KID)).findFirst().get();
        assertThat(kasInfo3.URL).isEqualTo("https://kas3.example.com");
        assertThat(kasInfo3.Algorithm).isEqualTo("ec:secp384r1");
        assertThat(kasInfo3.PublicKey).isEqualTo("pem3");
    }

    @Test
    void returnsOnlyDefaultKasesIfPresent() {
        var kas1 = new Config.KASInfo();
        kas1.URL = "https://kas1.example.com";
        kas1.Default = true;

        var kas2 = new Config.KASInfo();
        kas2.URL = "https://kas2.example.com";
        kas2.Default = false;

        var kas3 = new Config.KASInfo();
        kas3.URL = "https://kas3.example.com";
        kas3.Default = true;

        var config = new Config.TDFConfig();
        config.kasInfoList.addAll(List.of(kas1, kas2, kas3));

        List<String> result = Planner.defaultKases(config);

        Assertions.assertThat(result).containsExactlyInAnyOrder("https://kas1.example.com", "https://kas3.example.com");
    }

    @Test
    void returnsAllKasesIfNoDefault() {
        var kas1 = new Config.KASInfo();
        kas1.URL = "https://kas1.example.com";
        kas1.Default = false;

        var kas2 = new Config.KASInfo();
        kas2.URL = "https://kas2.example.com";
        kas2.Default = null; // not set

        var config = new Config.TDFConfig();
        config.kasInfoList.addAll(List.of(kas1, kas2));

        List<String> result = Planner.defaultKases(config);
        Assertions.assertThat(result).containsExactlyInAnyOrder("https://kas1.example.com", "https://kas2.example.com");
    }

    @Test
    void returnsEmptyListIfNoKases() {
        var config = new Config.TDFConfig();
        List<String> result = Planner.defaultKases(config);
        Assertions.assertThat(result).isEmpty();
    }

    @Test
    void usesProvidedSplitPlanWhenNotAutoconfigure() {
        var kas = Mockito.mock(SDK.KAS.class);
        Mockito.when(kas.getPublicKey(Mockito.any())).thenAnswer(invocation -> {
            Config.KASInfo kasInfo = invocation.getArgument(0, Config.KASInfo.class);
            var ret = new Config.KASInfo();
            ret.URL = kasInfo.URL;
            if (Objects.equals(kasInfo.URL, "https://kas1.example.com")) {
                ret.PublicKey = "pem1";
                ret.Algorithm = "rsa:2048";
                ret.KID = "kid1";
            } else if (Objects.equals(kasInfo.URL, "https://kas2.example.com")) {
                ret.PublicKey = "pem2";
                ret.Algorithm = "ec:secp256r1";
                ret.KID = "kid2";
            } else {
                throw new IllegalArgumentException("Unexpected KAS URL: " + kasInfo.URL);
            }
            return ret;
        });
        // Arrange
        var kas1 = new Config.KASInfo();
        kas1.URL = "https://kas1.example.com";
        kas1.KID = "kid1";
        kas1.Algorithm = "rsa:2048";

        var kas2 = new Config.KASInfo();
        kas2.URL = "https://kas2.example.com";
        kas2.KID = "kid2";
        kas2.Algorithm = "ec:secp256";

        var splitStep1 = new Autoconfigure.KeySplitStep(kas1.URL, "split1");
        var splitStep2 = new Autoconfigure.KeySplitStep(kas2.URL, "split2");

        var tdfConfig = new Config.TDFConfig();
        tdfConfig.autoconfigure = false;
        tdfConfig.kasInfoList.add(kas1);
        tdfConfig.kasInfoList.add(kas2);
        tdfConfig.splitPlan = List.of(splitStep1, splitStep2);

        var planner = new Planner(tdfConfig, new FakeServicesBuilder().setKas(kas).build(), (ignore1, ignored2) -> { throw new IllegalArgumentException("no granter needed"); });

        // Act
        Map<String, List<Config.KASInfo>> splits = planner.getSplits();

        // Assert
        Assertions.assertThat(splits).hasSize(2);
        Assertions.assertThat(splits.get("split1")).extracting("URL").containsExactly("https://kas1.example.com");
        Assertions.assertThat(splits.get("split2")).extracting("URL").containsExactly("https://kas2.example.com");
    }
}
