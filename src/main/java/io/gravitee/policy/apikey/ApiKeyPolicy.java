/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.policy.apikey;

import static io.gravitee.gateway.reactive.api.policy.SecurityToken.TokenType.API_KEY;
import static io.gravitee.gateway.reactive.api.policy.SecurityToken.TokenType.MD5_API_KEY;

import io.gravitee.common.http.GraviteeHttpHeader;
import io.gravitee.common.http.HttpStatusCode;
import io.gravitee.gateway.api.service.ApiKey;
import io.gravitee.gateway.api.service.ApiKeyService;
import io.gravitee.gateway.reactive.api.ExecutionFailure;
import io.gravitee.gateway.reactive.api.context.ContextAttributes;
import io.gravitee.gateway.reactive.api.context.InternalContextAttributes;
import io.gravitee.gateway.reactive.api.context.base.BaseExecutionContext;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainExecutionContext;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainRequest;
import io.gravitee.gateway.reactive.api.context.kafka.KafkaConnectionContext;
import io.gravitee.gateway.reactive.api.context.mqtt.MqttAuthContext;
import io.gravitee.gateway.reactive.api.context.mqtt.MqttAuthPhase;
import io.gravitee.gateway.reactive.api.context.mqtt.MqttReasonCode;
import io.gravitee.gateway.reactive.api.policy.SecurityToken;
import io.gravitee.gateway.reactive.api.policy.http.HttpSecurityPolicy;
import io.gravitee.gateway.reactive.api.policy.kafka.KafkaSecurityPolicy;
import io.gravitee.gateway.reactive.api.policy.mqtt.MqttAuthResult;
import io.gravitee.gateway.reactive.api.policy.mqtt.MqttSecurityPolicy;
import io.gravitee.policy.apikey.configuration.ApiKeyPolicyConfiguration;
import io.gravitee.policy.apikey.configuration.ApiKeySource;
import io.gravitee.policy.v3.apikey.ApiKeyPolicyV3;
import io.reactivex.rxjava3.core.Completable;
import io.reactivex.rxjava3.core.Maybe;
import io.reactivex.rxjava3.core.Single;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Date;
import java.util.Optional;
import java.util.function.Function;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.NameCallback;
import lombok.CustomLog;
import lombok.SneakyThrows;
import org.apache.kafka.common.security.plain.PlainAuthenticateCallback;
import org.apache.kafka.common.security.scram.ScramCredential;
import org.apache.kafka.common.security.scram.ScramCredentialCallback;
import org.apache.kafka.common.security.scram.internals.ScramFormatter;
import org.apache.kafka.common.security.scram.internals.ScramMechanism;
import org.jspecify.annotations.Nullable;
import org.springframework.util.DigestUtils;
import org.springframework.util.StringUtils;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
@CustomLog
public class ApiKeyPolicy extends ApiKeyPolicyV3 implements HttpSecurityPolicy, KafkaSecurityPolicy, MqttSecurityPolicy {

    static final String ATTR_API_KEY = ContextAttributes.ATTR_PREFIX + "api-key";
    static final String ATTR_INTERNAL_API_KEY = "api-key";
    static final String API_KEY_HEADER_PROPERTY = "policy.api-key.header";
    static final String API_KEY_QUERY_PARAMETER_PROPERTY = "policy.api-key.param";
    static final String DEFAULT_API_KEY_QUERY_PARAMETER = "api-key";
    static final String DEFAULT_API_KEY_HEADER_PARAMETER = GraviteeHttpHeader.X_GRAVITEE_API_KEY;
    static final String AUTHORIZATION_HEADER = "Authorization";
    static final String BEARER_PREFIX = "Bearer ";

    @Nullable
    static String API_KEY_HEADER, API_KEY_QUERY_PARAMETER;

    public ApiKeyPolicy(@Nullable ApiKeyPolicyConfiguration configuration) {
        super(configuration != null ? configuration : ApiKeyPolicyConfiguration.DEFAULT);
    }

    @Override
    public String id() {
        return "api-key";
    }

    @Override
    public Maybe<SecurityToken> extractSecurityToken(HttpPlainExecutionContext ctx) {
        final Optional<String> apiKeyOpt = extractApiKey(ctx);
        if (apiKeyOpt.isPresent()) {
            String apiKey = apiKeyOpt.get();
            if (apiKey.isBlank()) {
                return Maybe.just(SecurityToken.invalid(API_KEY));
            }
            ctx.setInternalAttribute(ATTR_INTERNAL_API_KEY, apiKey);
            return Maybe.just(SecurityToken.forApiKey(apiKey));
        }
        return Maybe.empty();
    }

    /**
     * {@inheritDoc}
     * Validate the subscription, as a valid shared API Key can be linked to a closed or expired subscription.
     *
     * @return <code>true</code>, indicating that the subscription must be validated.
     */
    @Override
    public boolean requireSubscription() {
        return true;
    }

    /**
     * Order set to 500 to make sure it will be executed before lower security policies such a Keyless but after higher security policies such as Jwt or OAuth2.
     *
     * @return 500
     */
    @Override
    public int order() {
        return 500;
    }

    @Override
    public Completable onRequest(final HttpPlainExecutionContext ctx) {
        return handleSecurity(ctx);
    }

    private Completable handleSecurity(final HttpPlainExecutionContext ctx) {
        return Completable.defer(() -> {
            try {
                Optional<String> requestApiKey = extractApiKey(ctx);

                if (requestApiKey.isEmpty()) {
                    // The API Key is required
                    return interrupt401(ctx, API_KEY_MISSING_KEY);
                }

                final Optional<ApiKey> apiKeyOpt = ctx
                    .getComponent(ApiKeyService.class)
                    .getByApiAndKey(ctx.getAttribute(ContextAttributes.ATTR_API), requestApiKey.get());

                if (this.handleApiKey(apiKeyOpt, ctx, (apiKey -> true))) {
                    return Completable.complete();
                }
            } catch (Throwable t) {
                ctx.withLogger(log).warn("An exception occurred when trying to verify apikey.", t);
            }

            return interrupt401(ctx, API_KEY_INVALID_KEY);
        }).doOnTerminate(() -> cleanupApiKey(ctx));
    }

    private boolean isApiKeyValid(BaseExecutionContext ctx, ApiKey apiKey) {
        return !apiKey.isRevoked() && (apiKey.getExpireAt() == null || apiKey.getExpireAt().after(new Date(ctx.timestamp())));
    }

    private Completable interrupt401(HttpPlainExecutionContext ctx, String key) {
        return ctx.interruptWith(new ExecutionFailure(HttpStatusCode.UNAUTHORIZED_401).key(key).message(API_KEY_UNAUTHORIZED_MESSAGE));
    }

    private Optional<String> extractApiKey(HttpPlainExecutionContext ctx) {
        String apiKey = ctx.getInternalAttribute(ATTR_INTERNAL_API_KEY);
        if (apiKey != null) {
            return Optional.of(apiKey);
        }

        final HttpPlainRequest request = ctx.request();
        final ApiKeySource source = apiKeyPolicyConfiguration.resolveSource();

        return switch (source) {
            case HEADER -> extractFromHeader(request, resolveHeaderNameOrDefault()).or(() ->
                extractFromQueryParam(request, API_KEY_QUERY_PARAMETER)
            );
            case BEARER -> extractFromBearer(request);
            case QUERY_PARAMETER -> extractFromQueryParam(request, API_KEY_QUERY_PARAMETER);
        };
    }

    private String resolveHeaderNameOrDefault() {
        return apiKeyPolicyConfiguration
            .resolveHeaderName() // policy config
            .or(() -> Optional.ofNullable(API_KEY_HEADER)) // gravitee.yaml config
            .orElse(GraviteeHttpHeader.X_GRAVITEE_API_KEY); // default
    }

    private static Optional<String> extractFromHeader(HttpPlainRequest request, String headerName) {
        if (!StringUtils.hasText(headerName) || !request.headers().contains(headerName)) {
            return Optional.empty();
        }
        return Optional.ofNullable(request.headers().get(headerName));
    }

    private static Optional<String> extractFromQueryParam(HttpPlainRequest request, @Nullable String paramName) {
        if (!StringUtils.hasText(paramName) || !request.parameters().containsKey(paramName)) {
            return Optional.empty();
        }
        return Optional.ofNullable(request.parameters().getFirst(paramName));
    }

    private static Optional<String> extractFromBearer(HttpPlainRequest request) {
        if (!request.headers().contains(AUTHORIZATION_HEADER)) {
            return Optional.empty();
        }
        final String authorization = request.headers().get(AUTHORIZATION_HEADER);
        if (authorization == null || authorization.length() < BEARER_PREFIX.length()) {
            return Optional.empty();
        }
        if (!authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            return Optional.empty();
        }
        return Optional.of(authorization.substring(BEARER_PREFIX.length()).trim());
    }

    private void cleanupApiKey(HttpPlainExecutionContext ctx) {
        if (!apiKeyPolicyConfiguration.isPropagateApiKey()) {
            switch (apiKeyPolicyConfiguration.resolveSource()) {
                case BEARER -> ctx.request().headers().remove(AUTHORIZATION_HEADER);
                case HEADER -> {
                    ctx.request().headers().remove(resolveHeaderNameOrDefault());
                    if (StringUtils.hasText(API_KEY_QUERY_PARAMETER)) {
                        ctx.request().parameters().remove(API_KEY_QUERY_PARAMETER);
                    }
                }
                case QUERY_PARAMETER -> {
                    if (StringUtils.hasText(API_KEY_QUERY_PARAMETER)) {
                        ctx.request().parameters().remove(API_KEY_QUERY_PARAMETER);
                    }
                }
            }
        }
        ctx.removeInternalAttribute(ATTR_INTERNAL_API_KEY);
    }

    @Override
    public Maybe<SecurityToken> extractSecurityToken(KafkaConnectionContext ctx) {
        Callback[] callbacks = ctx.callbacks();
        String username = null;
        for (Callback callback : callbacks) {
            if (callback instanceof NameCallback nameCallback) {
                // With SASL_PLAIN or SCRAM, we expect the username to be a md5 hash of the api-key, for security and privacy.
                username = nameCallback.getName();
                if (username == null || username.isBlank()) {
                    username = nameCallback.getDefaultName();
                }
                if (username == null || username.isBlank()) {
                    return Maybe.just(SecurityToken.invalid(MD5_API_KEY));
                }
            } else if (callback instanceof PlainAuthenticateCallback passwordCallback) {
                String password = String.valueOf(passwordCallback.password());
                if (DigestUtils.md5DigestAsHex(password.getBytes()).equals(username)) {
                    // here username is the md5sum of the apikey
                    return Maybe.just(SecurityToken.forMD5ApiKey(username));
                } else {
                    // authentication is not using md5, so we try the custom apikey convention
                    // where apikey = `username:password`
                    return Maybe.just(SecurityToken.forApiKey(username + ':' + password));
                }
            } else if (callback instanceof ScramCredentialCallback scramCredentialCallback) {
                // here username is the md5sum of the apikey
                return Maybe.just(SecurityToken.forMD5ApiKey(username));
            }
        }
        return Maybe.empty();
    }

    @Override
    public Completable authenticate(KafkaConnectionContext ctx) {
        return Completable.defer(() -> {
            SecurityToken token = ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_SECURITY_TOKEN);

            Optional<ApiKey> apiKeyOpt = Optional.empty();

            if (token.getTokenType().equals(MD5_API_KEY.name())) {
                apiKeyOpt = ctx
                    .getComponent(ApiKeyService.class)
                    .getByApiAndMd5Key(ctx.getAttribute(ContextAttributes.ATTR_API), token.getTokenValue());
            } else if (token.getTokenType().equals(API_KEY.name())) {
                apiKeyOpt = ctx
                    .getComponent(ApiKeyService.class)
                    .getByApiAndKey(ctx.getAttribute(ContextAttributes.ATTR_API), token.getTokenValue());
            }

            if (
                this.handleApiKey(apiKeyOpt, ctx, apiKey -> {
                    Callback[] callbacks = ctx.callbacks();
                    for (Callback callback : callbacks) {
                        if (callback instanceof PlainAuthenticateCallback plainAuthenticateCallback) {
                            // apikey can be equal to the password (in case MD5 is used) or ends with the password (in case of Custom ApiKey)
                            if (apiKey.getKey().endsWith(String.valueOf(plainAuthenticateCallback.password()))) {
                                plainAuthenticateCallback.authenticated(true);
                                return true;
                            }
                        } else if (callback instanceof ScramCredentialCallback scramCredentialCallback) {
                            ScramCredential scramCredential = createScramCredential(
                                apiKey.getKey(),
                                ScramMechanism.forMechanismName(ctx.saslMechanism())
                            );
                            scramCredentialCallback.scramCredential(scramCredential);
                            return true;
                        }
                    }
                    return false;
                })
            ) {
                return Completable.complete();
            }
            return Completable.error(new Exception(API_KEY_INVALID_KEY));
        });
    }

    /**
     * {@inheritDoc}
     * The API key travels in the CONNECT packet as with Kafka SASL PLAIN: the user name is the MD5 hash of the key and
     * the password is the key. Otherwise the key is the custom key {@code username:password}. A client that uses MQTT 5.0
     * enhanced authentication (an Authentication Method) is left to the other plans.
     */
    @Override
    public Maybe<SecurityToken> extractSecurityToken(MqttAuthContext ctx) {
        return Maybe.defer(() -> {
            if (ctx.authenticationMethod().isPresent()) {
                return Maybe.empty();
            }
            final Optional<String> password = mqttPassword(ctx);
            if (password.isEmpty()) {
                return Maybe.empty();
            }
            final String username = ctx.username().filter(StringUtils::hasText).orElse(null);
            if (username == null) {
                return Maybe.just(SecurityToken.invalid(MD5_API_KEY));
            }
            if (DigestUtils.md5DigestAsHex(password.get().getBytes(StandardCharsets.UTF_8)).equals(username)) {
                return Maybe.just(SecurityToken.forMD5ApiKey(username));
            }
            return Maybe.just(SecurityToken.forApiKey(username + ':' + password.get()));
        });
    }

    /**
     * {@inheritDoc}
     * Single round. A client without an Authentication Method cannot re-authenticate (MQTT 5.0 §4.12): a new key needs a
     * new connection, so a re-authentication is refused. A wrong, unknown, revoked or expired key gives
     * {@link MqttReasonCode#BAD_USER_NAME_OR_PASSWORD}. The gateway looks up the subscription of the key before this call,
     * so it normally refuses an unknown or revoked key itself. An error of the API key service is propagated: the gateway
     * chooses the reason code. The key expiry is not given as a credential deadline: the gateway's periodic revalidation
     * closes the connection, as for Kafka.
     */
    @Override
    public Single<MqttAuthResult> authenticate(MqttAuthContext ctx) {
        return Single.defer(() -> {
            if (ctx.authPhase() != MqttAuthPhase.CONNECT) {
                return Single.just(MqttAuthResult.failure(MqttReasonCode.NOT_AUTHORIZED));
            }
            final SecurityToken token = ctx.getInternalAttribute(InternalContextAttributes.ATTR_INTERNAL_SECURITY_TOKEN);
            final Optional<String> password = mqttPassword(ctx);
            if (token == null || token.isInvalid() || password.isEmpty()) {
                return Single.just(MqttAuthResult.failure(MqttReasonCode.BAD_USER_NAME_OR_PASSWORD));
            }

            final Optional<ApiKey> apiKeyOpt;
            if (token.getTokenType().equals(MD5_API_KEY.name())) {
                apiKeyOpt = ctx
                    .getComponent(ApiKeyService.class)
                    .getByApiAndMd5Key(ctx.getAttribute(ContextAttributes.ATTR_API), token.getTokenValue());
            } else if (token.getTokenType().equals(API_KEY.name())) {
                apiKeyOpt = ctx
                    .getComponent(ApiKeyService.class)
                    .getByApiAndKey(ctx.getAttribute(ContextAttributes.ATTR_API), token.getTokenValue());
            } else {
                apiKeyOpt = Optional.empty();
            }

            // With MD5, the key is the password; a custom key is looked up as `username:password`.
            final String expectedKey = token.getTokenType().equals(MD5_API_KEY.name()) ? password.get() : token.getTokenValue();
            if (this.handleApiKey(apiKeyOpt, ctx, apiKey -> apiKey.getKey().equals(expectedKey))) {
                return Single.just(MqttAuthResult.success());
            }
            return Single.just(MqttAuthResult.failure(MqttReasonCode.BAD_USER_NAME_OR_PASSWORD));
        });
    }

    private static Optional<String> mqttPassword(MqttAuthContext ctx) {
        return ctx.password().map(password -> new String(password, StandardCharsets.UTF_8));
    }

    @SneakyThrows
    private ScramCredential createScramCredential(String password, ScramMechanism mechanism) {
        // Number of iterations for PBKDF2
        int iterations = 4096;

        // Generate a random salt (typically 16 bytes)
        byte[] salt = new byte[25];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(salt);

        // ScramFormatter helps derive the storedKey and serverKey
        ScramFormatter formatter = new ScramFormatter(mechanism);

        // Generate storedKey and serverKey using the formatter
        return formatter.generateCredential(salt, formatter.saltedPassword(password, salt, iterations), iterations);
    }

    private boolean handleApiKey(Optional<ApiKey> apiKeyOpt, BaseExecutionContext ctx, Function<ApiKey, Boolean> handleIfApiKeyIsValid) {
        if (apiKeyOpt.isPresent()) {
            ApiKey apiKey = apiKeyOpt.get();

            // Add data about api-key, plan, application and subscription into the execution context.
            ctx.setAttribute(ContextAttributes.ATTR_APPLICATION, apiKey.getApplication());
            ctx.setAttribute(ContextAttributes.ATTR_SUBSCRIPTION_ID, apiKey.getSubscription());
            ctx.setAttribute(ContextAttributes.ATTR_PLAN, apiKey.getPlan());
            ctx.setAttribute(ATTR_API_KEY, apiKey.getKey());

            if (isApiKeyValid(ctx, apiKey)) {
                return handleIfApiKeyIsValid.apply(apiKey);
            }
        }
        return false;
    }
}
