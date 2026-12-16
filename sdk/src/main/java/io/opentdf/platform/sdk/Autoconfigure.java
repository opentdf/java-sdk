package io.opentdf.platform.sdk;

import com.connectrpc.ConnectException;
import io.opentdf.platform.policy.Attribute;
import io.opentdf.platform.policy.AttributeRuleTypeEnum;
import io.opentdf.platform.policy.SimpleKasKey;
import io.opentdf.platform.policy.Value;
import io.opentdf.platform.policy.attributes.AttributesServiceClientInterface;
import io.opentdf.platform.policy.attributes.GetKeyMappingsByFqnsRequest;
import io.opentdf.platform.policy.attributes.GetKeyMappingsByFqnsResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nonnull;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.StringJoiner;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The RuleType class defines a set of constants that represent various types of attribute rules.
 * These constants are used to specify the nature and behavior of attribute rules in the context
 * of key management and policy enforcement.
 */
class RuleType {
    public static final String HIERARCHY = "hierarchy";
    public static final String ALL_OF = "allOf";
    public static final String ANY_OF = "anyOf";
    public static final String UNSPECIFIED = "unspecified";
}

/**
 * The Autoconfigure class provides methods for configuring and retrieving
 * mapped KAS (Key Access Server) keys related to attribute values.
 * This class includes functionality to create granter instances based on
 * attributes either from a list of attribute values or from a service.
 */
public class Autoconfigure {

    private static Logger logger = LoggerFactory.getLogger(Autoconfigure.class);

    private Autoconfigure() {
        // Prevent instantiation, this class is a utility class that is only used statically
    }

    static class KeySplitTemplate {
        final String kas;
        final String splitID;
        final String kid;
        final KeyType keyType;
        final String pem;

        @Override
        public String toString() {
            return "KeySplitTemplate{" +
                    "kas='" + kas + '\'' +
                    ", splitID='" + splitID + '\'' +
                    ", kid='" + kid + '\'' +
                    ", keyType=" + keyType +
                    '}';
        }

        @Override
        public boolean equals(Object o) {
            if (o == null || getClass() != o.getClass()) return false;
            KeySplitTemplate that = (KeySplitTemplate) o;
            return Objects.equals(kas, that.kas) && Objects.equals(splitID, that.splitID) && Objects.equals(kid, that.kid) && keyType == that.keyType && Objects.equals(pem, that.pem);
        }

        @Override
        public int hashCode() {
            return Objects.hash(kas, splitID, kid, keyType, pem);
        }

        public KeySplitTemplate(String kas, String splitID, String kid, KeyType keyType) {
            this(kas, splitID, kid, keyType, null);
        }

        public KeySplitTemplate(String kas, String splitID, String kid, KeyType keyType, String pem) {
            this.kas = kas;
            this.splitID = splitID;
            this.kid = kid;
            this.keyType = keyType;
            this.pem = pem;
        }
    }

    public static class KeySplitStep {
        final String kas;
        final String splitID;

        KeySplitStep(String kas, String splitId) {
            this.kas = Objects.requireNonNull(kas);
            this.splitID = Objects.requireNonNull(splitId);
        }

        @Override
        public boolean equals(Object o) {
            if (o == null || getClass() != o.getClass()) return false;
            KeySplitStep that = (KeySplitStep) o;
            return Objects.equals(kas, that.kas) && Objects.equals(splitID, that.splitID);
        }

        @Override
        public int hashCode() {
            return Objects.hash(kas, splitID);
        }

        @Override
        public String toString() {
            return "KeySplitStep{" +
                    "kas='" + kas + '\'' +
                    ", splitID='" + splitID + '\'' +
                    '}';
        }
    }

    private static String normalizeFqn(String fqn) {
        return fqn.toLowerCase(Locale.ROOT);
    }

    // Utility class for an attribute name FQN.
    static class AttributeNameFQN {
        private final String url;
        private final String key;

        public AttributeNameFQN(String url) throws AutoConfigureException {
            Pattern pattern = Pattern.compile("^(https?://[\\w./-]+)/attr/([^/\\s]*)$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find() || matcher.group(1) == null || matcher.group(2) == null) {
                throw new AutoConfigureException("invalid type: attribute regex fail");
            }

            try {
                URLDecoder.decode(matcher.group(2), StandardCharsets.UTF_8);
            } catch (Exception e) {
                throw new AutoConfigureException("invalid type: error in attribute name [" + matcher.group(2) + "]");
            }

            this.url = url;
            this.key = normalizeFqn(url);
        }

        @Override
        public String toString() {
            return url;
        }

        public AttributeValueFQN select(String value) throws AutoConfigureException {
            String newUrl = String.format("%s/value/%s", url, URLEncoder.encode(value, StandardCharsets.UTF_8));
            return new AttributeValueFQN(newUrl);
        }

        public String prefix() {
            return url;
        }

        public String getKey() {
            return key;
        }

        public String authority() throws AutoConfigureException {
            Pattern pattern = Pattern.compile("^(https?://[\\w./-]+)/attr/[^/\\s]*$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new AutoConfigureException("invalid type");
            }
            return matcher.group(1);
        }

        public String name() throws AutoConfigureException {
            Pattern pattern = Pattern.compile("^https?://[\\w./-]+/attr/([^/\\s]*)$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new AutoConfigureException("invalid attribute");
            }
            try {
                return URLDecoder.decode(matcher.group(1), StandardCharsets.UTF_8.name());
            } catch (Exception e) {
                throw new AutoConfigureException("invalid type");
            }
        }
    }

    // Utility class for an attribute value FQN.
    static class AttributeValueFQN {
        private final String url;
        private final String key;

        public AttributeValueFQN(String url) throws AutoConfigureException {
            Pattern pattern = Pattern.compile("^(https?://[\\w./-]+)/attr/(\\S*)/value/(\\S*)$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find() || matcher.group(1) == null || matcher.group(2) == null || matcher.group(3) == null) {
                throw new AutoConfigureException("invalid type: attribute regex fail for [" + url + "]");
            }

            try {
                URLDecoder.decode(matcher.group(2), StandardCharsets.UTF_8.name());
                URLDecoder.decode(matcher.group(3), StandardCharsets.UTF_8.name());
            } catch (UnsupportedEncodingException | IllegalArgumentException e) {
                throw new AutoConfigureException("invalid type: error in attribute or value");
            }

            this.url = url;
            this.key = normalizeFqn(url);
        }

        @Override
        public String toString() {
            return url;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (obj == null || !(obj instanceof AttributeValueFQN)) {
                return false;
            }
            AttributeValueFQN afqn = (AttributeValueFQN) obj;
            if (this.key.equals(afqn.key)) {
                return true;
            }
            return false;
        }

        @Override
        public int hashCode() {
            return Objects.hash(key);
        }

        String getKey() {
            return key;
        }

        String authority() {
            Pattern pattern = Pattern.compile("^(https?://[\\w./-]+)/attr/\\S*/value/\\S*$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new RuntimeException("invalid type");
            }
            return matcher.group(1);
        }

        AttributeNameFQN prefix() throws AutoConfigureException {
            Pattern pattern = Pattern.compile("^(https?://[\\w./-]+/attr/\\S*)/value/\\S*$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new RuntimeException("invalid type");
            }
            return new AttributeNameFQN(matcher.group(1));
        }

        String value() {
            Pattern pattern = Pattern.compile("^https?://[\\w./-]+/attr/\\S*/value/(\\S*)$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new RuntimeException("invalid type");
            }
            try {
                return URLDecoder.decode(matcher.group(1), StandardCharsets.UTF_8.name());
            } catch (UnsupportedEncodingException | IllegalArgumentException e) {
                throw new RuntimeException("invalid type", e);
            }
        }

        String name() {
            Pattern pattern = Pattern.compile("^https?://[\\w./-]+/attr/(\\S*)/value/\\S*$");
            Matcher matcher = pattern.matcher(url);
            if (!matcher.find()) {
                throw new RuntimeException("invalid attributeInstance");
            }
            try {
                return URLDecoder.decode(matcher.group(1), StandardCharsets.UTF_8.name());
            }  catch (UnsupportedEncodingException | IllegalArgumentException e) {
                throw new RuntimeException("illegal attribute instance", e);
            }
        }
    }

    // Structure capable of generating a split plan from a given set of data tags.
    static class Granter {
        private final List<AttributeValueFQN> policy;
        private final Map<String, Attribute> definitions = new HashMap<>();
        private final Map<String, List<PublicKeyInfo>> mappedKeys = new HashMap<>();
        private final Map<String, Set<SimpleKasKey>> registeredKeys = new HashMap<>();

        Granter(List<AttributeValueFQN> policy) {
            this.policy = policy;
        }

        List<AttributeValueFQN> getPolicy() {
            return policy;
        }

        void addMappedKeys(AttributeValueFQN fqn, List<SimpleKasKey> keys, Attribute attr) {
            Set<SimpleKasKey> keySet = new HashSet<>(keys);
            if (definitions.containsKey(fqn.key)) {
                if (definitions.get(fqn.key).getRuleValue() != attr.getRuleValue()
                        || !registeredKeys.get(fqn.key).equals(keySet)) {
                    throw new AutoConfigureException("conflicting mappings for attribute value [" + fqn.key + "]");
                }
                return;
            }
            List<PublicKeyInfo> mapped = new ArrayList<>();
            for (SimpleKasKey key : keys) {
                mapped.add(publicKeyInfo(key, "mapped key for [" + fqn + "]"));
            }
            definitions.put(fqn.key, attr);
            registeredKeys.put(fqn.key, keySet);
            mappedKeys.put(fqn.key, mapped);
        }

        private static PublicKeyInfo publicKeyInfo(SimpleKasKey key, String description) {
            var publicKey = key.getPublicKey();
            if (key.getKasUri().trim().equalsIgnoreCase("DEFAULT")) {
                throw new AutoConfigureException(description + " has an invalid KAS URI: DEFAULT");
            }
            if (key.getKasUri().isBlank() || publicKey.getKid().isBlank() || publicKey.getPem().isBlank()) {
                throw new AutoConfigureException(description + " must include a KAS URI, key ID and public key PEM");
            }
            KeyType type;
            try {
                type = KeyType.fromAlgorithm(publicKey.getAlgorithm());
            } catch (IllegalArgumentException e) {
                throw new AutoConfigureException(description + " has an unsupported algorithm", e);
            }
            return new PublicKeyInfo(key.getKasUri(), publicKey.getKid(), type.toString(), publicKey.getPem());
        }

        List<KeySplitTemplate> getSplits(List<Config.KASInfo> defaultKases, Supplier<String> genSplitID, Supplier<Optional<SimpleKasKey>> baseKeySupplier) throws AutoConfigureException {
            List<String> missing = new ArrayList<>();
            boolean anyMapped = false;
            for (AttributeValueFQN fqn : policy) {
                List<PublicKeyInfo> keys = mappedKeys.get(fqn.key);
                if (keys == null || keys.isEmpty()) {
                    missing.add(fqn.toString());
                } else {
                    anyMapped = true;
                }
            }
            if (anyMapped) {
                if (!missing.isEmpty()) {
                    throw new AutoConfigureException("no mapped keys for attribute values: " + String.join(", ", missing));
                }
                return planFromAttributes(genSplitID);
            }

            Optional<SimpleKasKey> baseKey = baseKeySupplier.get();
            if (baseKey.isPresent()) {
                PublicKeyInfo key = publicKeyInfo(baseKey.get(), "base key");
                return Collections.singletonList(new KeySplitTemplate(key.kas, "", key.kid, KeyType.fromString(key.algorithm), key.pem));
            }

            return generatePlanFromDefaultKases(defaultKases, genSplitID);
        }

        @Nonnull
        List<KeySplitTemplate> planFromAttributes(Supplier<String> genSplitID)
                throws AutoConfigureException {
            AttributeBooleanExpression b = constructAttributeBoolean();
            BooleanKeyExpression k = assignKeysTo(b);
            if (k == null) {
                throw new AutoConfigureException("Error assigning keys to attribute");
            }

            k = k.reduce();
            int l = k.size();
            if (l == 0) {
                throw new AutoConfigureException("mapped keys produced an empty plan");
            }

            List<KeySplitTemplate> steps = new ArrayList<>();
            for (KeyClause v : k.values) {
                String splitID = (l > 1) ? genSplitID.get() : "";
                for (PublicKeyInfo o : v.values) {
                    KeyType keyType = o.algorithm != null ? KeyType.fromString(o.algorithm) : null;
                    steps.add(new KeySplitTemplate(o.kas, splitID, o.kid, keyType, o.pem));
                }
            }
            return steps;
        }

        static List<KeySplitTemplate> generatePlanFromDefaultKases(List<Config.KASInfo> defaultKases, Supplier<String> genSplitID) {
            if (defaultKases == null || defaultKases.isEmpty() || defaultKases.stream().anyMatch(kas ->
                    kas == null || kas.URL == null || kas.URL.isBlank()
                            || kas.PublicKey == null || kas.PublicKey.isBlank())) {
                throw new AutoConfigureException("no mapped keys or platform Base Key available; configure key mappings, "
                        + "a platform Base Key, or a KAS URL and explicit public key PEM for every default KAS");
            }
            List<KeySplitTemplate> result = new ArrayList<>();
            for (Config.KASInfo kas : defaultKases) {
                KeyType keyType = kas.Algorithm == null || kas.Algorithm.isEmpty()
                        ? null : KeyType.fromString(kas.Algorithm);
                String splitID = defaultKases.size() == 1 ? "" : genSplitID.get();
                result.add(new KeySplitTemplate(kas.URL, splitID, kas.KID, keyType, kas.PublicKey));
            }
            return result;
        }

        BooleanKeyExpression assignKeysTo(AttributeBooleanExpression e) {
            var keyClauses = new ArrayList<KeyClause>();
            for (var clause : e.must) {
                ArrayList<PublicKeyInfo> keys = new ArrayList<>();
                for (var value : clause.values) {
                    List<PublicKeyInfo> mapped = mappedKeys.get(value.key);
                    if (mapped == null || mapped.isEmpty()) {
                        throw new AutoConfigureException("no mapped keys for attribute value [" + value + "]");
                    }
                    keys.addAll(mapped);
                }
                String op = ruleToOperator(clause.def.getRule());
                if (op.equals(RuleType.UNSPECIFIED)) {
                    logger.warn("Unknown attribute rule type {}", op);
                }
                keyClauses.add(new KeyClause(op, keys));
            }
            return new BooleanKeyExpression(keyClauses);
        }

        /**
         * Constructs an AttributeBooleanExpression from the policy, splitting each attribute
         * into its own clause. Each clause contains the attribute definition and a list of
         * values.
         * @return
         * @throws AutoConfigureException
         */
        AttributeBooleanExpression constructAttributeBoolean() throws AutoConfigureException {
            Map<String, SingleAttributeClause> prefixes = new HashMap<>();
            List<String> sortedPrefixes = new ArrayList<>();
            for (AttributeValueFQN aP : policy) {
                AttributeNameFQN a = aP.prefix();
                SingleAttributeClause clause = prefixes.get(a.getKey());
                if (clause != null) {
                    clause.values.add(aP);
                } else {
                    Attribute definition = definitions.get(aP.key);
                    if (definition == null) {
                        throw new AutoConfigureException("no definition for attribute value [" + aP + "]");
                    }
                    var x = new SingleAttributeClause(definition, new ArrayList<>(Arrays.asList(aP)));
                    prefixes.put(a.getKey(), x);
                    sortedPrefixes.add(a.getKey());
                }
            }

            List<SingleAttributeClause> must = sortedPrefixes.stream()
                    .map(prefixes::get)
                    .collect(Collectors.toList());

            return new AttributeBooleanExpression(must);
        }

        static class SingleAttributeClause {

            private Attribute def;
            private List<AttributeValueFQN> values;

            public SingleAttributeClause(Attribute def, List<AttributeValueFQN> values) {
                this.def = def;
                this.values = values;
            }
        }

        static class AttributeBooleanExpression {

            private final List<SingleAttributeClause> must;

            public AttributeBooleanExpression(List<SingleAttributeClause> must) {
                this.must = must;
            }

            @Override
            public String toString() {
                if (must == null || must.isEmpty()) {
                    return "∅";
                }

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < must.size(); i++) {
                    SingleAttributeClause clause = must.get(i);
                    if (i > 0) {
                        sb.append("&");
                    }

                    List<AttributeValueFQN> values = clause.values;
                    if (values == null || values.isEmpty()) {
                        sb.append(clause.def.getFqn());
                    } else if (values.size() == 1) {
                        sb.append(values.get(0).toString());
                    } else {
                        sb.append(clause.def.getFqn());
                        sb.append("/value/{");

                        StringJoiner joiner = new StringJoiner(",");
                        for (AttributeValueFQN v : values) {
                            joiner.add(v.value());
                        }
                        sb.append(joiner.toString());
                        sb.append("}");
                    }
                }
                return sb.toString();
            }
        }

        static class PublicKeyInfo implements Comparable<PublicKeyInfo> {
            final String kas;
            final String kid;
            final String algorithm;
            final String pem;

            PublicKeyInfo(String kas, String kid, String algorithm, String pem) {
                this.kas = Objects.requireNonNull(kas);
                this.kid = kid;
                this.algorithm = algorithm;
                this.pem = pem;
            }

            String getKas() {
                return kas;
            }

            @Override
            public boolean equals(Object o) {
                if (o == null || getClass() != o.getClass()) return false;
                PublicKeyInfo that = (PublicKeyInfo) o;
                return Objects.equals(kas, that.kas) && Objects.equals(kid, that.kid) && Objects.equals(algorithm, that.algorithm) && Objects.equals(pem, that.pem);
            }

            @Override
            public int hashCode() {
                return Objects.hash(kas, kid, algorithm, pem);
            }

            @Override
            public int compareTo(PublicKeyInfo o) {
                if (this.kas.compareTo(o.kas) != 0) {
                    return this.kas.compareTo(o.kas);
                }
                if ((this.kid == null) != (o.kid == null)) {
                    return this.kid == null ? -1 : 1;
                }
                if (this.kid != null) {
                    if (this.kid.compareTo(o.kid) != 0) {
                        return this.kid.compareTo(o.kid);
                    }
                }
                if ((this.algorithm == null) != (o.algorithm == null)) {
                    return this.algorithm == null ? -1 : 1;
                }
                if (this.algorithm != null && this.algorithm.compareTo(o.algorithm) != 0) {
                    return this.algorithm.compareTo(o.algorithm);
                }
                if ((this.pem == null) != (o.pem == null)) {
                    return this.pem == null ? -1 : 1;
                }
                return this.pem == null ? 0 : this.pem.compareTo(o.pem);
            }
        }

        static class KeyClause {
            private final String operator;
            private final List<PublicKeyInfo> values;

            public KeyClause(String operator, List<PublicKeyInfo> values) {
                this.operator = operator;
                this.values = values;
            }

            @Override
            public String toString() {
                if (values.size() == 1) {
                    return "(" + values.get(0).getKas() + ")";
                }

                StringBuilder sb = new StringBuilder();
                sb.append("(");
                String op = "⋀";
                if (operator.equals(RuleType.ANY_OF)) {
                    op = "⋁";
                }

                for (int i = 0; i < values.size(); i++) {
                    if (i > 0) {
                        sb.append(op);
                    }
                    sb.append(values.get(i).getKas());
                }
                sb.append(")");

                return sb.toString();
            }
        }

        static class BooleanKeyExpression {
            private final List<KeyClause> values;

            public BooleanKeyExpression(List<KeyClause> values) {
                this.values = values;
            }

            @Override
            public String toString() {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < values.size(); i++) {
                    if (i > 0) {
                        sb.append("&");
                    }
                    sb.append(values.get(i).toString());
                }
                return sb.toString();
            }

            public int size() {
                int count = 0;
                for (KeyClause v : values) {
                    count += v.values.size();
                }
                return count;
            }

            public BooleanKeyExpression reduce() {
                List<Disjunction> conjunction = new ArrayList<>();
                for (KeyClause v : values) {
                    if (v.operator.equals(RuleType.ANY_OF)) {
                        Disjunction terms = sortedNoDupes(v.values);
                        if (!terms.isEmpty() && !within(conjunction, terms)) {
                            conjunction.add(terms);
                        }
                    } else {
                        for (PublicKeyInfo k : v.values) {
                            Disjunction terms = new Disjunction();
                            terms.add(k);
                            if (!within(conjunction, terms)) {
                                conjunction.add(terms);
                            }
                        }
                    }
                }
                if (conjunction.isEmpty()) {
                    return new BooleanKeyExpression(new ArrayList<>());
                }

                List<KeyClause> newValues = new ArrayList<>();
                for (List<PublicKeyInfo> d : conjunction) {
                    List<PublicKeyInfo> pki = new ArrayList<>();
                    pki.addAll(d);
                    newValues.add(new KeyClause(RuleType.ANY_OF, pki));
                }
                return new BooleanKeyExpression(newValues);
            }

            public Disjunction sortedNoDupes(List<PublicKeyInfo> l) {
                Set<PublicKeyInfo> set = new HashSet<>();
                Disjunction list = new Disjunction();

                for (PublicKeyInfo e : l) {
                    if (set.add(e)) {
                        list.add(e);
                    }
                }

                Collections.sort(list);
                return list;
            }

        }

        static class Disjunction extends ArrayList<PublicKeyInfo> {

            public boolean less(Disjunction r) {
                int m = Math.min(this.size(), r.size());
                for (int i = 0; i < m; i++) {
                    int comparison = this.get(i).compareTo(r.get(i));
                    if (comparison < 0) {
                        return true;
                    }
                    if (comparison > 0) {
                        return false;
                    }
                }
                return this.size() < r.size();
            }

            public boolean equals(Object obj) {
                if (this == obj) {
                    return true;
                }
                if (obj == null || getClass() != obj.getClass()) {
                    return false;
                }
                Disjunction r = (Disjunction) obj;
                if (this.size() != r.size()) {
                    return false;
                }
                for (int i = 0; i < this.size(); i++) {
                    if (!this.get(i).equals(r.get(i))) {
                        return false;
                    }
                }
                return true;
            }

            @Override
            public int hashCode() {
                return super.hashCode();
            }

        }

        public static boolean within(List<Disjunction> list, Disjunction e) {
            for (Disjunction v : list) {
                if (e.equals(v)) {
                    return true;
                }
            }
            return false;
        }

        public static String ruleToOperator(AttributeRuleTypeEnum e) {
            switch (e) {
                case ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF:
                    return "allOf";
                case ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF:
                    return "anyOf";
                case ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY:
                    return "hierarchy";
                case ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED:
                    return "unspecified";
                default:
                    return "";
            }
        }

    }

    // The cache argument is retained for callers compiled against the previous factory signature.
    static Granter newGranterFromAttributes(KASKeyCache keyCache, Value... attrValues) throws AutoConfigureException {
        List<AttributeValueFQN> policy = new ArrayList<>();
        for (Value value : attrValues) {
            if (!value.hasAttribute()) {
                throw new AutoConfigureException("tried to use an attribute that is not initialized");
            }
            policy.add(new AttributeValueFQN(value.getFqn()));
        }
        Granter granter = new Granter(policy);
        for (int i = 0; i < attrValues.length; i++) {
            Value value = attrValues[i];
            Attribute attribute = value.getAttribute();
            List<SimpleKasKey> keys = value.getKasKeysList();
            if (keys.isEmpty()) {
                keys = attribute.getKasKeysList();
            }
            if (keys.isEmpty()) {
                keys = attribute.getNamespace().getKasKeysList();
            }
            granter.addMappedKeys(policy.get(i), keys, attribute);
        }
        return granter;
    }

    // The service resolves value > definition > namespace mapping precedence.
    // An absent mapping is unmapped, not a reason to issue a legacy attribute lookup.
    static Granter newGranterFromService(AttributesServiceClientInterface as, KASKeyCache keyCache, AttributeValueFQN... fqns) throws AutoConfigureException {
        GetKeyMappingsByFqnsRequest request = GetKeyMappingsByFqnsRequest.newBuilder()
                .addAllFqns(Arrays.stream(fqns).map(AttributeValueFQN::toString).collect(Collectors.toList()))
                .build();
        GetKeyMappingsByFqnsResponse response;
        try {
            response = RequestHelper.getOrThrow(as.getKeyMappingsByFqnsBlocking(request, Collections.emptyMap()).execute());
        } catch (ConnectException e) {
            throw new AutoConfigureException("error getting key mappings for attribute FQNs", e);
        }

        Granter granter = new Granter(Arrays.asList(fqns));
        Map<String, GetKeyMappingsByFqnsResponse.AttributeKeyMapping> mappings = new HashMap<>();
        for (var entry : response.getFqnKeyMappingsMap().entrySet()) {
            String normalized = normalizeFqn(entry.getKey());
            var mapping = entry.getValue();
            var previous = mappings.putIfAbsent(normalized, mapping);
            if (previous != null && (previous.getRuleValue() != mapping.getRuleValue()
                    || !new HashSet<>(previous.getKeysList()).equals(new HashSet<>(mapping.getKeysList())))) {
                throw new AutoConfigureException("conflicting key mappings in service response for [" + normalized + "]");
            }
        }
        for (AttributeValueFQN fqn : fqns) {
            var mapping = mappings.get(fqn.getKey());
            if (mapping == null) {
                continue;
            }
            Attribute attr = Attribute.newBuilder().setFqn(fqn.prefix().toString()).setRule(mapping.getRule()).build();
            granter.addMappedKeys(fqn, mapping.getKeysList(), attr);
        }
        return granter;
    }

    static Autoconfigure.Granter createGranter(SDK.Services services, Config.TDFConfig tdfConfig) {
        if (tdfConfig.attributeValues != null && !tdfConfig.attributeValues.isEmpty()) {
            Set<String> offlineFqns = tdfConfig.attributeValues.stream()
                    .map(value -> new AttributeValueFQN(value.getFqn()).getKey())
                    .collect(Collectors.toSet());
            if (tdfConfig.attributes != null) {
                List<String> missing = tdfConfig.attributes.stream()
                        .filter(fqn -> !offlineFqns.contains(fqn.getKey()))
                        .map(AttributeValueFQN::toString)
                        .collect(Collectors.toList());
                if (!missing.isEmpty()) {
                    throw new AutoConfigureException("cannot combine offline attribute values with additional attribute FQNs: "
                            + String.join(", ", missing));
                }
            }
            return Autoconfigure.newGranterFromAttributes(null, tdfConfig.attributeValues.toArray(new Value[0]));
        } else if (tdfConfig.attributes != null && !tdfConfig.attributes.isEmpty()) {
            return Autoconfigure.newGranterFromService(services.attributes(), null,
                    tdfConfig.attributes.toArray(new Autoconfigure.AttributeValueFQN[0]));
        }
        return new Autoconfigure.Granter(new ArrayList<>());
    }
}
