package io.opentdf.platform.sdk;

import com.connectrpc.Code;
import io.opentdf.platform.policy.Algorithm;
import io.opentdf.platform.policy.Attribute;
import io.opentdf.platform.policy.AttributeRuleTypeEnum;
import io.opentdf.platform.policy.KeyAccessServer;
import io.opentdf.platform.policy.Namespace;
import io.opentdf.platform.policy.SimpleKasKey;
import io.opentdf.platform.policy.SimpleKasPublicKey;
import io.opentdf.platform.policy.Value;
import io.opentdf.platform.policy.attributes.AttributesServiceClient;
import io.opentdf.platform.policy.attributes.GetKeyMappingsByFqnsResponse;
import io.opentdf.platform.sdk.Autoconfigure.AttributeNameFQN;
import io.opentdf.platform.sdk.Autoconfigure.AttributeValueFQN;
import io.opentdf.platform.sdk.Autoconfigure.Granter;
import io.opentdf.platform.sdk.Autoconfigure.KeySplitTemplate;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AutoconfigureTest {
    private static final String NS = "https://example.com";
    private static final AttributeRuleTypeEnum ANY = AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF;
    private static final AttributeRuleTypeEnum ALL = AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF;

    private static SimpleKasKey key(String name) {
        return SimpleKasKey.newBuilder()
                .setKasUri("https://" + name + ".example.com/kas")
                .setPublicKey(SimpleKasPublicKey.newBuilder()
                        .setKid(name + "-kid")
                        .setPem(name + "-pem")
                        .setAlgorithm(Algorithm.ALGORITHM_EC_P521))
                .build();
    }

    private static Attribute attribute(String name, AttributeRuleTypeEnum rule, Namespace namespace, SimpleKasKey... keys) {
        Attribute.Builder builder = Attribute.newBuilder().setFqn(NS + "/attr/" + name)
                .setRule(rule).setNamespace(namespace);
        for (SimpleKasKey key : keys) {
            builder.addKasKeys(key);
        }
        return builder.build();
    }

    private static Value value(Attribute attr, String name, SimpleKasKey... keys) {
        Value.Builder builder = Value.newBuilder().setAttribute(attr).setValue(name)
                .setFqn(attr.getFqn() + "/value/" + name);
        for (SimpleKasKey key : keys) {
            builder.addKasKeys(key);
        }
        return builder.build();
    }

    private static KeySplitTemplate split(SimpleKasKey key, String splitId) {
        return new KeySplitTemplate(key.getKasUri(), splitId, key.getPublicKey().getKid(),
                KeyType.EC521Key, key.getPublicKey().getPem());
    }

    private static Config.KASInfo defaultKas(String url, String kid, String pem, String algorithm) {
        Config.KASInfo info = new Config.KASInfo();
        info.URL = url;
        info.KID = kid;
        info.PublicKey = pem;
        info.Algorithm = algorithm;
        return info;
    }

    private static String nextId(AtomicInteger counter) {
        return Integer.toString(counter.getAndIncrement());
    }

    @Test
    void attributeFqnsDecodeAndRejectMalformedValues() {
        AttributeNameFQN attr = new AttributeNameFQN("https://a-b.example.com/attr/Need%20to%20Know");
        assertThat(attr.authority()).isEqualTo("https://a-b.example.com");
        assertThat(attr.name()).isEqualTo("Need to Know");
        AttributeValueFQN selected = attr.select("a b");
        assertThat(selected.name()).isEqualTo("Need to Know");
        assertThat(selected.value()).isEqualTo("a b");
        assertThat(selected.prefix().getKey()).isEqualTo(attr.getKey());
        assertThat(selected).isEqualTo(new AttributeValueFQN("https://a-b.example.com/attr/NEED%20TO%20KNOW/value/A+B"));
        assertThatThrownBy(() -> new AttributeNameFQN("https://example.com/attr/%😁"))
                .isInstanceOf(AutoConfigureException.class);
        assertThatThrownBy(() -> new AttributeValueFQN("https://example.com/attr/a/value/%😁"))
                .isInstanceOf(AutoConfigureException.class);
        assertThatThrownBy(() -> new AttributeValueFQN("file://example.com/attr/a/value/b"))
                .isInstanceOf(AutoConfigureException.class);
    }

    @Test
    void fqnAndSplitStepValueSemantics() {
        AttributeValueFQN value = new AttributeValueFQN("https://example.com/attr/a/value/%F0%9F%98%81");
        assertThat(value.value()).isEqualTo("😁");
        assertThat(value.authority()).isEqualTo("https://example.com");
        assertThatThrownBy(() -> new AttributeNameFQN("https://example.com/attr/a/value/b"))
                .isInstanceOf(AutoConfigureException.class);
        assertThatThrownBy(() -> new AttributeValueFQN("https://example.com/attr/a/value"))
                .isInstanceOf(AutoConfigureException.class);
        Autoconfigure.KeySplitStep step = new Autoconfigure.KeySplitStep("kas", "split");
        assertThat(step).isEqualTo(new Autoconfigure.KeySplitStep("kas", "split"));
        assertThat(step.hashCode()).isEqualTo(new Autoconfigure.KeySplitStep("kas", "split").hashCode());
        assertThat(step).isNotEqualTo(new Autoconfigure.KeySplitStep("kas", "other"));
    }

    @Test
    void offlineMappingsUseValueThenAttributeThenNamespaceAndIgnoreGrants() {
        SimpleKasKey namespaceKey = key("namespace");
        SimpleKasKey attributeKey = key("attribute");
        SimpleKasKey valueKey = key("value");
        Namespace ns = Namespace.newBuilder().addKasKeys(namespaceKey)
                .addGrants(KeyAccessServer.newBuilder().setUri("https://legacy.example.com/kas"))
                .build();
        Attribute attr = attribute("a", ANY, ns, attributeKey);
        Attribute fallback = attribute("b", ANY, ns);
        Value valueWithLegacyGrant = value(fallback, "namespace").toBuilder()
                .addGrants(KeyAccessServer.newBuilder().setUri("https://ignored.example.com/kas"))
                .build();
        KASKeyCache cache = mock(KASKeyCache.class);
        Granter granter = Autoconfigure.newGranterFromAttributes(cache,
                value(attr, "value", valueKey), value(attr, "attribute"), valueWithLegacyGrant);

        AtomicInteger ids = new AtomicInteger();
        assertThat(granter.getSplits(List.of(new Config.KASInfo()), () -> nextId(ids), () -> {
            throw new AssertionError("mapped policy must not use base key");
        })).containsExactly(split(attributeKey, "0"), split(valueKey, "0"), split(namespaceKey, "1"));
        verifyNoInteractions(cache);
    }

    @Test
    void duplicateOfflineFqnsRejectConflictingKeySetsAndRules() {
        Attribute any = attribute("a", ANY, Namespace.getDefaultInstance());
        Attribute all = attribute("a", ALL, Namespace.getDefaultInstance());
        Value first = value(any, "v", key("first"));
        Value differentKey = value(any, "V", key("second"));
        Value empty = value(any, "V");
        Value differentRule = value(all, "V", key("first"));
        for (List<Value> pair : List.of(List.of(first, differentKey), List.of(first, empty),
                List.of(empty, first), List.of(first, differentRule))) {
            assertThatThrownBy(() -> Autoconfigure.newGranterFromAttributes(null, pair.toArray(new Value[0])))
                    .isInstanceOf(AutoConfigureException.class)
                    .hasMessageContaining("conflicting").hasMessageContaining(first.getFqn());
        }
    }

    @Test
    void duplicateOfflineFqnsAllowEquivalentKeySetsInDifferentOrder() {
        Attribute any = attribute("a", ANY, Namespace.getDefaultInstance());
        SimpleKasKey a = key("a");
        SimpleKasKey b = key("b");
        Granter granter = Autoconfigure.newGranterFromAttributes(null,
                value(any, "v", a, b), value(any, "V", b, a));
        assertThat(granter.getSplits(List.of(), () -> "split", Optional::empty))
                .containsExactly(split(a, "split"), split(b, "split"));
        Granter unmapped = Autoconfigure.newGranterFromAttributes(null, value(any, "v"), value(any, "V"));
        SimpleKasKey base = key("base");
        assertThat(unmapped.getSplits(List.of(), () -> "unused", () -> Optional.of(base)))
                .containsExactly(split(base, ""));
    }

    @Test
    void defaultSentinelIsRejectedAsMappedKasBeforePlanning() {
        SimpleKasKey invalid = key("bad").toBuilder().setKasUri("DEFAULT").build();
        for (AttributeRuleTypeEnum rule : List.of(ANY, ALL)) {
            Attribute attr = attribute("a", rule, Namespace.getDefaultInstance());
            assertThatThrownBy(() -> Autoconfigure.newGranterFromAttributes(null, value(attr, "v", key("good"), invalid)))
                    .isInstanceOf(AutoConfigureException.class).hasMessageContaining("DEFAULT");
        }
        AttributeValueFQN fqn = new AttributeValueFQN(NS + "/attr/a/value/v");
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(fqn.getKey(), GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(ANY).addKeys(invalid).build()).build();
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
        assertThatThrownBy(() -> Autoconfigure.newGranterFromService(service, null, fqn))
                .isInstanceOf(AutoConfigureException.class).hasMessageContaining("DEFAULT");
    }

    @Test
    void reductionDoesNotTreatDefaultAsASpecialTerm() {
        var term = new Granter.PublicKeyInfo("DEFAULT", "kid", "ec:secp521r1", "pem");
        for (String operator : List.of(RuleType.ANY_OF, RuleType.ALL_OF)) {
            var clause = new Granter.KeyClause(operator, List.of(term));
            var reduced = new Granter.BooleanKeyExpression(List.of(clause)).reduce();
            assertThat(reduced.size()).isEqualTo(1);
            assertThat(reduced.toString()).contains("DEFAULT");
        }
    }

    @Test
    void booleanRulesAndRepeatedKeysKeepTheirConjunctionAndDisjunctionSemantics() {
        Namespace ns = Namespace.getDefaultInstance();
        Attribute any = attribute("country", ANY, ns);
        Attribute all = attribute("need", ALL, ns);
        Attribute hierarchy = attribute("classification", AttributeRuleTypeEnum.ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, ns);
        SimpleKasKey uk = key("uk");
        SimpleKasKey us = key("us");
        SimpleKasKey hcs = key("hcs");
        SimpleKasKey si = key("si");
        Granter granter = Autoconfigure.newGranterFromAttributes(null,
                value(any, "uk", uk), value(any, "us", us), value(any, "duplicate", uk),
                value(all, "hcs", hcs), value(all, "si", si), value(hierarchy, "secret", hcs));
        AtomicInteger ids = new AtomicInteger();
        assertThat(granter.getSplits(List.of(), () -> nextId(ids), Optional::empty))
                .containsExactly(split(uk, "0"), split(us, "0"), split(hcs, "1"), split(si, "2"));
    }

    @Test
    void differentPemValuesAreNotSilentlyDeduplicated() {
        SimpleKasKey first = key("same");
        SimpleKasKey second = first.toBuilder().setPublicKey(first.getPublicKey().toBuilder().setPem("other-pem")).build();
        Attribute attr = attribute("a", ANY, Namespace.getDefaultInstance());
        Granter granter = Autoconfigure.newGranterFromAttributes(null, value(attr, "v", first, second));
        assertThat(granter.getSplits(List.of(), () -> "split", Optional::empty))
                .containsExactly(split(second, "split"), split(first, "split"));
    }

    @Test
    void serviceUsesMappingsDirectlyAndDoesNotPopulateCache() {
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        KASKeyCache cache = mock(KASKeyCache.class);
        AttributeValueFQN fqn = new AttributeValueFQN(NS + "/attr/a/value/v");
        SimpleKasKey mapped = key("mapped");
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(fqn.getKey(), GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(ALL).addKeys(mapped).build()).build();
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));

        Granter granter = Autoconfigure.newGranterFromService(service, cache, fqn);
        assertThat(granter.getSplits(List.of(), () -> "unused", Optional::empty)).containsExactly(split(mapped, ""));
        verify(service, never()).getAttributeValuesByFqnsBlocking(any(), any());
        verifyNoInteractions(cache);
    }

    @Test
    void serviceResolvesMixedCaseResponseKeyAgainstNormalizedRequest() {
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        AttributeValueFQN fqn = new AttributeValueFQN(NS + "/attr/a/value/one");
        SimpleKasKey mapped = key("mapped");
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(NS + "/attr/A/value/One", GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(ALL).addKeys(mapped).build()).build();
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
        Granter granter = Autoconfigure.newGranterFromService(service, null, fqn);
        assertThat(granter.getSplits(List.of(), () -> "unused", () -> {
            throw new AssertionError("mapped key must be used");
        })).containsExactly(split(mapped, ""));
    }

    @Test
    void serviceRejectsConflictingNormalizedResponseKeysAndAllowsEquivalentSets() {
        AttributeValueFQN fqn = new AttributeValueFQN(NS + "/attr/a/value/one");
        String mixedCase = NS + "/attr/A/value/One";
        SimpleKasKey a = key("a");
        SimpleKasKey b = key("b");
        var first = GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                .setRule(ANY).addKeys(a).addKeys(b).build();
        var equivalent = GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                .setRule(ANY).addKeys(b).addKeys(a).build();
        var differentKey = GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                .setRule(ANY).addKeys(a).build();
        var empty = GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder().setRule(ANY).build();
        var differentRule = equivalent.toBuilder().setRule(ALL).build();
        for (var conflicting : List.of(differentKey, empty, differentRule)) {
            AttributesServiceClient service = mock(AttributesServiceClient.class);
            var response = GetKeyMappingsByFqnsResponse.newBuilder()
                    .putFqnKeyMappings(fqn.getKey(), first).putFqnKeyMappings(mixedCase, conflicting).build();
            when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
            assertThatThrownBy(() -> Autoconfigure.newGranterFromService(service, null, fqn))
                    .isInstanceOf(AutoConfigureException.class)
                    .hasMessageContaining("conflicting").hasMessageContaining(fqn.getKey());
        }
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(fqn.getKey(), first).putFqnKeyMappings(mixedCase, equivalent).build();
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
        Granter granter = Autoconfigure.newGranterFromService(service, null, fqn);
        assertThat(granter.getSplits(List.of(), () -> "split", Optional::empty))
                .containsExactly(split(a, "split"), split(b, "split"));
    }

    @Test
    void mixedMappedAndUnmappedPolicyFailsWithAllMissingValues() {
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        AttributeValueFQN mapped = new AttributeValueFQN(NS + "/attr/a/value/one");
        AttributeValueFQN empty = new AttributeValueFQN(NS + "/attr/b/value/two");
        AttributeValueFQN omitted = new AttributeValueFQN(NS + "/attr/c/value/three");
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(mapped.getKey(), GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(ALL).addKeys(key("mapped")).build())
                .putFqnKeyMappings(empty.getKey(), GetKeyMappingsByFqnsResponse.AttributeKeyMapping.getDefaultInstance())
                .build();
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
        Granter granter = Autoconfigure.newGranterFromService(service, null, mapped, empty, omitted);
        assertThatThrownBy(() -> granter.getSplits(List.of(new Config.KASInfo()), () -> "id", () -> Optional.of(key("base"))))
                .isInstanceOf(AutoConfigureException.class)
                .hasMessageContaining(empty.toString()).hasMessageContaining(omitted.toString());
        verify(service, never()).getAttributeValuesByFqnsBlocking(any(), any());
    }

    @Test
    void offlineMixedPolicyCannotDropAnUnmappedTerm() {
        Attribute mapped = attribute("mapped", ANY, Namespace.getDefaultInstance());
        Attribute unmapped = attribute("unmapped", ALL, Namespace.getDefaultInstance());
        Value missing = value(unmapped, "missing");
        Granter granter = Autoconfigure.newGranterFromAttributes(null, value(mapped, "present", key("mapped")), missing);
        assertThatThrownBy(() -> granter.getSplits(List.of(), () -> "id", Optional::empty))
                .isInstanceOf(AutoConfigureException.class).hasMessageContaining(missing.getFqn());
    }

    @Test
    void whollyUnmappedAndEmptyPoliciesPreferBaseKeyOverDefaults() {
        Attribute attr = attribute("a", ANY, Namespace.getDefaultInstance());
        SimpleKasKey base = key("base");
        for (Granter granter : List.of(Autoconfigure.newGranterFromAttributes(null),
                Autoconfigure.newGranterFromAttributes(null, value(attr, "one"), value(attr, "two")))) {
            assertThat(granter.getSplits(List.of(new Config.KASInfo()), () -> "unused", () -> Optional.of(base)))
                    .containsExactly(split(base, ""));
        }
    }

    @Test
    void omittedServiceMappingsUseBaseWithoutLegacyLookup() {
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        when(service.getKeyMappingsByFqnsBlocking(any(), any()))
                .thenReturn(TestUtil.successfulUnaryCall(GetKeyMappingsByFqnsResponse.getDefaultInstance()));
        Granter granter = Autoconfigure.newGranterFromService(service, null, new AttributeValueFQN(NS + "/attr/a/value/v"));
        SimpleKasKey base = key("base");
        assertThat(granter.getSplits(List.of(), () -> "unused", () -> Optional.of(base))).containsExactly(split(base, ""));
        verify(service, never()).getAttributeValuesByFqnsBlocking(any(), any());
    }

    @Test
    void missingBaseUsesCompleteDefaultsWithPemAndKeyMetadata() {
        Granter granter = Autoconfigure.newGranterFromAttributes(null);
        Config.KASInfo one = defaultKas("https://a.example.com", "kid-a", "pem-a", "ec:secp521r1");
        Config.KASInfo two = defaultKas("https://b.example.com", null, "pem-b", "");
        AtomicInteger ids = new AtomicInteger();
        assertThat(granter.getSplits(List.of(one, two), () -> nextId(ids), Optional::empty))
                .containsExactly(new KeySplitTemplate(one.URL, "0", "kid-a", KeyType.EC521Key, "pem-a"),
                        new KeySplitTemplate(two.URL, "1", null, null, "pem-b"));

        Config.KASInfo single = defaultKas("https://single.example.com", null, "pem-single", null);
        assertThat(granter.getSplits(List.of(single), () -> { throw new AssertionError("single default needs no split ID"); }, Optional::empty))
                .containsExactly(new KeySplitTemplate(single.URL, "", null, null, "pem-single"));
        Attribute unmapped = attribute("unmapped", ANY, Namespace.getDefaultInstance());
        Granter unmappedGranter = Autoconfigure.newGranterFromAttributes(null, value(unmapped, "v"));
        assertThat(unmappedGranter.getSplits(List.of(single), () -> "unused", Optional::empty))
                .containsExactly(new KeySplitTemplate(single.URL, "", null, null, "pem-single"));
    }

    @Test
    void incompleteDefaultsFailActionablyWithoutOmittingAnyRecipients() {
        Granter granter = Autoconfigure.newGranterFromAttributes(null);
        Config.KASInfo valid = defaultKas("https://valid.example.com", "kid", "pem", null);
        List<Config.KASInfo> invalid = List.of(
                defaultKas(null, "kid", "pem", null), defaultKas(" ", "kid", "pem", null),
                defaultKas("https://missing.example.com", "kid", null, null),
                defaultKas("https://missing.example.com", "kid", " ", null));
        for (Config.KASInfo bad : invalid) {
            AtomicInteger ids = new AtomicInteger();
            assertThatThrownBy(() -> granter.getSplits(List.of(valid, bad), () -> nextId(ids), Optional::empty))
                    .isInstanceOf(AutoConfigureException.class).hasMessageContaining("explicit public key PEM")
                    .hasMessageContaining("mappings").hasMessageContaining("Base Key");
            assertThat(ids).hasValue(0);
        }
        assertThatThrownBy(() -> granter.getSplits(Collections.emptyList(), () -> "unused", Optional::empty))
                .isInstanceOf(AutoConfigureException.class).hasMessageContaining("explicit public key PEM");
    }

    @Test
    void unsupportedExplicitDefaultAlgorithmIsRejected() {
        Granter granter = Autoconfigure.newGranterFromAttributes(null);
        Config.KASInfo invalid = defaultKas("https://default.example.com", null, "pem", "unsupported");
        assertThatThrownBy(() -> granter.getSplits(List.of(invalid), () -> "unused", Optional::empty))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("unsupported");
    }

    @Test
    void incompleteMappedOrBaseKeysFailInsteadOfFallingBack() {
        Attribute attr = attribute("a", ANY, Namespace.getDefaultInstance());
        SimpleKasKey good = key("good");
        List<SimpleKasKey> invalid = List.of(
                good.toBuilder().setKasUri(" ").build(),
                good.toBuilder().setPublicKey(good.getPublicKey().toBuilder().setKid(" ")).build(),
                good.toBuilder().setPublicKey(good.getPublicKey().toBuilder().setPem("")).build(),
                good.toBuilder().setPublicKey(good.getPublicKey().toBuilder().setAlgorithm(Algorithm.ALGORITHM_UNSPECIFIED)).build());
        for (SimpleKasKey bad : invalid) {
            assertThatThrownBy(() -> Autoconfigure.newGranterFromAttributes(null, value(attr, "v", good, bad)))
                    .isInstanceOf(AutoConfigureException.class).hasMessageContaining("mapped key");
            Granter empty = Autoconfigure.newGranterFromAttributes(null);
            assertThatThrownBy(() -> empty.getSplits(List.of(new Config.KASInfo()), () -> "id", () -> Optional.of(bad)))
                    .isInstanceOf(AutoConfigureException.class).hasMessageContaining("base key");
        }
    }

    @Test
    void mappingServiceErrorsIncludingUnimplementedNeverUseLegacyLookup() {
        for (Code code : List.of(Code.UNIMPLEMENTED, Code.UNAVAILABLE)) {
            AttributesServiceClient service = mock(AttributesServiceClient.class);
            when(service.getKeyMappingsByFqnsBlocking(any(), any()))
                    .thenReturn(TestUtil.failedUnaryCall(code, "service failed"));
            assertThatThrownBy(() -> Autoconfigure.newGranterFromService(service, null,
                    new AttributeValueFQN(NS + "/attr/a/value/v")))
                    .isInstanceOf(AutoConfigureException.class).hasMessageContaining("key mappings");
            verify(service, never()).getAttributeValuesByFqnsBlocking(any(), any());
        }
    }

    @Test
    void factoryChoosesOfflineValuesOverServiceAndNeedsNoKasCache() {
        SDK.Services services = mock(SDK.Services.class);
        Attribute attr = attribute("a", ANY, Namespace.getDefaultInstance());
        Value val = value(attr, "v", key("mapped"));
        Value second = value(attr, "other", key("mapped"));
        Config.TDFConfig config = Config.newTDFConfig(
                Config.withDataAttributeValues(val), Config.withDataAttributeValues(second));
        Granter granter = Autoconfigure.createGranter(services, config);
        assertThat(granter.getPolicy()).containsExactly(
                new AttributeValueFQN(val.getFqn()), new AttributeValueFQN(second.getFqn()));
        assertThat(granter.getSplits(List.of(), () -> "unused", Optional::empty)).containsExactly(split(key("mapped"), ""));
        verifyNoInteractions(services);
    }

    @Test
    void factoryUsesServiceForFqnsWithoutAccessingKasCache() {
        SDK.Services services = mock(SDK.Services.class);
        AttributesServiceClient service = mock(AttributesServiceClient.class);
        AttributeValueFQN fqn = new AttributeValueFQN(NS + "/attr/a/value/v");
        var response = GetKeyMappingsByFqnsResponse.newBuilder()
                .putFqnKeyMappings(fqn.getKey(), GetKeyMappingsByFqnsResponse.AttributeKeyMapping.newBuilder()
                        .setRule(ANY).addKeys(key("mapped")).build()).build();
        when(services.attributes()).thenReturn(service);
        when(service.getKeyMappingsByFqnsBlocking(any(), any())).thenReturn(TestUtil.successfulUnaryCall(response));
        Config.TDFConfig config = new Config.TDFConfig();
        Config.withDataAttributes(fqn.toString()).accept(config);
        Granter granter = Autoconfigure.createGranter(services, config);
        assertThat(granter.getPolicy()).containsExactly(fqn);
        assertThat(granter.getSplits(List.of(), () -> "unused", Optional::empty)).containsExactly(split(key("mapped"), ""));
        verify(services, never()).kas();
    }

    @Test
    void factoryRejectsAdditionalFqnsInsteadOfSilentlyOmittingThem() {
        SDK.Services services = mock(SDK.Services.class);
        Value offline = value(attribute("a", ANY, Namespace.getDefaultInstance()), "v", key("mapped"));
        String extra = NS + "/attr/other/value/missing";
        List<Config.TDFConfig> configs = List.of(
                Config.newTDFConfig(Config.withDataAttributes(extra), Config.withDataAttributeValues(offline)),
                Config.newTDFConfig(Config.withDataAttributeValues(offline), Config.withDataAttributes(extra)),
                Config.newTDFConfig(Config.withDataAttributeValues(extra), Config.withDataAttributeValues(offline)),
                Config.newTDFConfig(Config.withDataAttributeValues(offline), Config.withDataAttributeValues(extra)));

        for (Config.TDFConfig config : configs) {
            assertThatThrownBy(() -> Autoconfigure.createGranter(services, config))
                    .isInstanceOf(AutoConfigureException.class)
                    .hasMessageContaining("cannot combine offline")
                    .hasMessageContaining(extra);
        }
        verifyNoInteractions(services);
    }

    @Test
    void uninitializedAttributeIsRejected() {
        assertThatThrownBy(() -> Autoconfigure.newGranterFromAttributes(null, Value.newBuilder().setFqn(NS + "/attr/a/value/v").build()))
                .isInstanceOf(AutoConfigureException.class).hasMessageContaining("not initialized");
    }

    @Test
    void invalidPlannerConfigurationsAreRejected() {
        Config.TDFConfig config = new Config.TDFConfig();
        config.autoconfigure = true;
        config.splitPlan = List.of(new Autoconfigure.KeySplitStep("kas1", ""));
        Planner planner = new Planner(config, new FakeServicesBuilder().build(), (a, b) -> { throw new AssertionError(); });
        assertThatThrownBy(planner::getSplits).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cannot use autoconfigure with a split plan");
    }
}
