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
import io.opentdf.platform.policy.attributes.AttributesServiceClientInterface;
import io.opentdf.platform.policy.attributes.GetKeyMappingsByFqnsResponse;
import io.opentdf.platform.wellknownconfiguration.GetWellKnownConfigurationResponse;
import io.opentdf.platform.wellknownconfiguration.WellKnownServiceClientInterface;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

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
                .hasMessageContaining("explicit public key PEM");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"rsa:2048", "rsa:4096", "ec:secp256r1", "ec:secp384r1", "ec:secp521r1"})
    void autoconfigureWrapsWithDiscoveredBaseKeyWithoutCallingKas(String wireAlgorithm) {
        var wellknownService = wellknownService(baseKeyConfiguration(structuredBaseKey(wireAlgorithm)));
        var kas = Mockito.mock(SDK.KAS.class);
        // The KAS default key differs from the base key.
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
        config.kasInfoList.add(explicitKey("https://example.com/base_key", "thekid", "rsa:2048", "stale-pem", true));
        config.kasInfoList.add(explicitKey("https://other.example.com", "other", null, null, true));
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

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void mappedKeysAreUsedDirectlyWithColdOrExpiredCache(boolean expired) {
        var attributeService = Mockito.mock(AttributesServiceClientInterface.class);
        String fqn = "https://example.com/attr/classification/value/public";
        var mappedKey = SimpleKasKey.newBuilder()
                .setKasUri("https://mapped.example.com")
                .setPublicKey(SimpleKasPublicKey.newBuilder()
                        .setKid("mapped-kid")
                        .setAlgorithm(Algorithm.ALGORITHM_EC_P256)
                        .setPem("mapped-pem"))
                .build();
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(fqn, GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
                        .addKeys(mappedKey).build())
                .build();
        Mockito.when(attributeService.getKeyMappingsByFqnsBlocking(Mockito.any(), Mockito.anyMap()))
                .thenReturn(TestUtil.successfulUnaryCall(response));

        var cache = Mockito.spy(new KASKeyCache());
        if (expired) {
            cache.store(explicitKey("https://mapped.example.com", "mapped-kid", "ec:secp256r1", "old-pem", false));
            cache.cache.values().iterator().next().timestamp = LocalDateTime.now().minusMinutes(10);
        }
        Mockito.clearInvocations(cache);
        var kas = Mockito.mock(SDK.KAS.class);
        Mockito.when(kas.getKeyCache()).thenReturn(cache);
        var wellknown = Mockito.mock(WellKnownServiceClientInterface.class);
        var services = new FakeServicesBuilder().setAttributesService(attributeService)
                .setWellknownService(wellknown).setKas(kas).build();
        var config = new Config.TDFConfig();
        config.attributes.add(new Autoconfigure.AttributeValueFQN(fqn));
        // Even a configured key with the same URL and KID must not override the mapping.
        config.kasInfoList.add(explicitKey("https://mapped.example.com", "mapped-kid", "ec:secp256r1", "explicit-pem", true));
        config.kasInfoList.add(explicitKey("https://other.example.com", "other", null, null, true));

        var splits = new Planner(config, services, Autoconfigure::createGranter).getSplits();

        Assertions.assertThat(splits).containsOnlyKeys("");
        Assertions.assertThat(splits.get("")).hasSize(1);
        var result = splits.get("").get(0);
        assertThat(result.URL).isEqualTo("https://mapped.example.com");
        assertThat(result.KID).isEqualTo("mapped-kid");
        assertThat(result.Algorithm).isEqualTo("ec:secp256r1");
        assertThat(result.PublicKey).isEqualTo("mapped-pem");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
        Mockito.verifyNoInteractions(cache, wellknown);
        Mockito.verify(attributeService, Mockito.never()).getAttributeValuesByFqnsBlocking(Mockito.any(), Mockito.anyMap());
    }

    @Test
    void mixedMappedAndUnmappedPolicyFailsRatherThanDroppingARecipient() {
        var attribute = Attribute.newBuilder()
                .setFqn("https://example.com/attr/classification")
                .setRule(AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF).build();
        var mapped = io.opentdf.platform.policy.Value.newBuilder()
                .setFqn("https://example.com/attr/classification/value/mapped")
                .setAttribute(attribute)
                .addKasKeys(SimpleKasKey.newBuilder().setKasUri("https://mapped.example.com")
                        .setPublicKey(SimpleKasPublicKey.newBuilder().setKid("kid")
                                .setAlgorithm(Algorithm.ALGORITHM_EC_P256).setPem("pem")))
                .build();
        var unmapped = io.opentdf.platform.policy.Value.newBuilder()
                .setFqn("https://example.com/attr/classification/value/unmapped")
                .setAttribute(attribute).build();
        var config = new Config.TDFConfig();
        config.attributeValues = List.of(mapped, unmapped);
        var kas = Mockito.mock(SDK.KAS.class);
        var wellknown = Mockito.mock(WellKnownServiceClientInterface.class);
        var services = new FakeServicesBuilder().setKas(kas).setWellknownService(wellknown).build();

        assertThatThrownBy(() -> new Planner(config, services, Autoconfigure::createGranter).getSplits())
                .isInstanceOf(AutoConfigureException.class);
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
        Mockito.verifyNoInteractions(wellknown);
    }

    @Test
    void unmappedFallbackPreservesEverySelectedExplicitKeyAtSameUrl() {
        var kas = Mockito.mock(SDK.KAS.class);
        var wellknown = wellknownService(Struct.getDefaultInstance());
        var config = configWithUnmappedAttribute();
        var first = explicitKey("https://kas.example.com", "kid-1", "rsa:2048", "pem-1", true);
        var second = explicitKey("https://kas.example.com", "kid-2", "ec:secp256r1", "pem-2", true);
        var third = explicitKey("https://kas.example.com", "kid-2", "ec:secp256r1", "pem-3", true);
        var nonDefault = explicitKey("https://other.example.com", "kid-3", null, null, false);
        config.kasInfoList.addAll(List.of(first, nonDefault, second, third));
        var services = new FakeServicesBuilder().setWellknownService(wellknown).setKas(kas).build();

        var splits = new Planner(config, services, Autoconfigure::createGranter).getSplits();

        Assertions.assertThat(splits).hasSize(3);
        Assertions.assertThat(splits.values()).allSatisfy(keys -> Assertions.assertThat(keys).hasSize(1));
        Assertions.assertThat(splits.values().stream().flatMap(List::stream).collect(Collectors.toList()))
                .extracting(k -> k.URL, k -> k.KID, k -> k.Algorithm, k -> k.PublicKey)
                .containsExactlyInAnyOrder(
                        tuple("https://kas.example.com", "kid-1", "rsa:2048", "pem-1"),
                        tuple("https://kas.example.com", "kid-2", "ec:secp256r1", "pem-2"),
                        tuple("https://kas.example.com", "kid-2", "ec:secp256r1", "pem-3"));
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @Test
    void autoPlanUsesEachSplitPemEvenWhenDefaultsAreReordered() {
        var config = configWithUnmappedAttribute();
        config.kasInfoList.add(explicitKey("https://kas.example.com", "kid", "rsa:2048", "pem-1", true));
        config.kasInfoList.add(explicitKey("https://kas.example.com", "kid", "rsa:2048", "pem-2", true));
        var granter = Mockito.mock(Autoconfigure.Granter.class);
        Mockito.when(granter.getSplits(Mockito.anyList(), Mockito.any(), Mockito.any())).thenAnswer(invocation -> {
            Supplier<Optional<SimpleKasKey>> baseKey = invocation.getArgument(2);
            assertThat(baseKey.get()).isEmpty();
            return List.of(
                    new Autoconfigure.KeySplitTemplate("https://kas.example.com", "first", "kid", KeyType.RSA2048Key, "pem-2"),
                    new Autoconfigure.KeySplitTemplate("https://kas.example.com", "second", "kid", KeyType.RSA2048Key, "pem-1"));
        });
        var kas = Mockito.mock(SDK.KAS.class);
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();

        var splits = new Planner(config, services, (s, c) -> granter).getSplits();

        Assertions.assertThat(splits).containsOnlyKeys("first", "second");
        Assertions.assertThat(splits.get("first")).extracting(k -> k.KID, k -> k.PublicKey)
                .containsExactly(tuple("kid", "pem-2"));
        Assertions.assertThat(splits.get("second")).extracting(k -> k.KID, k -> k.PublicKey)
                .containsExactly(tuple("kid", "pem-1"));
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void autoPlanRejectsSplitWithoutPem(String pem) {
        var granter = Mockito.mock(Autoconfigure.Granter.class);
        Mockito.when(granter.getSplits(Mockito.anyList(), Mockito.any(), Mockito.any()))
                .thenReturn(List.of(new Autoconfigure.KeySplitTemplate("https://kas.example.com", "", "kid", null, pem)));
        var kas = Mockito.mock(SDK.KAS.class);
        var services = new FakeServicesBuilder().setKas(kas).build();

        assertThatThrownBy(() -> new Planner(new Config.TDFConfig(), services, (s, c) -> granter).getSplits())
                .isInstanceOf(AutoConfigureException.class)
                .hasMessageContaining("public key PEM");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @Test
    void unmappedFallbackWithNoMarkedDefaultsUsesAllCompleteExplicitKeys() {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        var first = explicitKey("https://first.example.com", "first", "rsa:2048", "pem-1", false);
        var second = explicitKey("https://second.example.com", "second", null, "pem-2", false);
        config.kasInfoList.addAll(List.of(first, second));
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();

        var splits = new Planner(config, services, Autoconfigure::createGranter).getSplits();

        Assertions.assertThat(splits.values().stream().flatMap(List::stream).collect(Collectors.toList()))
                .extracting(k -> k.URL, k -> k.KID, k -> k.Algorithm, k -> k.PublicKey)
                .containsExactlyInAnyOrder(
                        tuple("https://first.example.com", "first", "rsa:2048", "pem-1"),
                        tuple("https://second.example.com", "second", null, "pem-2"));
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void unmappedFallbackRejectsIncompleteSelectedKeysWithoutDroppingRecipients(String missingPem) {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        config.kasInfoList.add(explicitKey("https://first.example.com", "kid-1", null, "pem-1", true));
        config.kasInfoList.add(explicitKey("https://second.example.com", "kid-2", null, missingPem, true));
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();
        assertThatThrownBy(() -> new Planner(config, services, Autoconfigure::createGranter).getSplits())
                .isInstanceOf(AutoConfigureException.class)
                .hasMessageContaining("explicit public key PEM");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void unmappedFallbackRejectsMissingKasUrl(String missingUrl) {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        config.kasInfoList.add(explicitKey(missingUrl, "kid", null, "pem", true));
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();

        assertThatThrownBy(() -> new Planner(config, services, Autoconfigure::createGranter).getSplits())
                .isInstanceOf(AutoConfigureException.class)
                .hasMessageContaining("explicit public key PEM");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @Test
    void unmappedFallbackRejectsIncompleteKeysWhenNoDefaultsAreMarked() {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        config.kasInfoList.add(explicitKey("https://first.example.com", "kid-1", null, "pem-1", false));
        config.kasInfoList.add(explicitKey("https://second.example.com", "kid-2", null, null, false));
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();

        assertThatThrownBy(() -> new Planner(config, services, Autoconfigure::createGranter).getSplits())
                .isInstanceOf(AutoConfigureException.class)
                .hasMessageContaining("explicit public key PEM");
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void nullDefaultIsValidatedOnlyWhenFallbackIsNeeded(boolean hasBaseKey) {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        config.kasInfoList.add(null);
        var configuration = hasBaseKey ? baseKeyConfiguration(structuredBaseKey("rsa:2048")) : Struct.getDefaultInstance();
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(configuration)).setKas(kas).build();
        var planner = new Planner(config, services, Autoconfigure::createGranter);

        if (hasBaseKey) {
            var splits = planner.getSplits();
            Assertions.assertThat(splits).containsOnlyKeys("");
            Assertions.assertThat(splits.get("")).extracting(k -> k.KID, k -> k.PublicKey)
                    .containsExactly(tuple("thekid", "thepem"));
        } else {
            assertThatThrownBy(planner::getSplits).isInstanceOf(AutoConfigureException.class)
                    .hasMessageContaining("explicit public key PEM");
        }
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    @Test
    void unmappedFallbackUsesSingleExplicitKeyWithKid() {
        var kas = Mockito.mock(SDK.KAS.class);
        var config = configWithUnmappedAttribute();
        var key = explicitKey("https://kas.example.com", "kid", "ec:secp256r1", "pem", false);
        config.kasInfoList.add(key);
        var services = new FakeServicesBuilder().setWellknownService(wellknownService(Struct.getDefaultInstance()))
                .setKas(kas).build();

        var splits = new Planner(config, services, Autoconfigure::createGranter).getSplits();

        Assertions.assertThat(splits).containsOnlyKeys("");
        Assertions.assertThat(splits.get(""))
                .extracting(k -> k.URL, k -> k.KID, k -> k.Algorithm, k -> k.PublicKey)
                .containsExactly(tuple("https://kas.example.com", "kid", "ec:secp256r1", "pem"));
        Mockito.verify(kas, Mockito.never()).getPublicKey(Mockito.any());
    }

    private static Config.KASInfo explicitKey(String url, String kid, String algorithm, String pem, boolean isDefault) {
        var key = new Config.KASInfo();
        key.URL = url;
        key.KID = kid;
        key.Algorithm = algorithm;
        key.PublicKey = pem;
        key.Default = isDefault;
        return key;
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
    void testFillingInKeysForManualPlan() {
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
        tdfConfig.autoconfigure = false;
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
        Map<String, List<Config.KASInfo>> filledInPlan = planner.resolveKeys(plan);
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

        List<Config.KASInfo> result = Planner.selectedDefaultKases(config);

        Assertions.assertThat(result).extracting(k -> k.URL)
                .containsExactlyInAnyOrder("https://kas1.example.com", "https://kas3.example.com");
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

        List<Config.KASInfo> result = Planner.selectedDefaultKases(config);
        Assertions.assertThat(result).extracting(k -> k.URL)
                .containsExactlyInAnyOrder("https://kas1.example.com", "https://kas2.example.com");
    }

    @Test
    void returnsEmptyListIfNoKases() {
        var config = new Config.TDFConfig();
        List<Config.KASInfo> result = Planner.selectedDefaultKases(config);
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
