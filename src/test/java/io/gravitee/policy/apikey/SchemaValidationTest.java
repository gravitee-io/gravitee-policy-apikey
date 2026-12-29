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

import static org.assertj.core.api.Assertions.*;

import io.gravitee.json.validation.InvalidJsonException;
import io.gravitee.json.validation.JsonSchemaValidator;
import io.gravitee.json.validation.JsonSchemaValidatorImpl;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.json.JSONException;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.skyscreamer.jsonassert.JSONAssert;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
public class SchemaValidationTest {

    static String configurationSchema;

    JsonSchemaValidator validator = new JsonSchemaValidatorImpl();

    @BeforeAll
    static void beforeAll() throws IOException {
        configurationSchema = Files.readString(Path.of("src/main/resources/schemas/schema-form.json"));
    }

    @Nested
    class Configuration {

        @Test
        void should_validate_valid_configuration() throws JSONException {
            String json = """
                 {
                  "propagateApiKey": true,
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "X-My-Api-Key"
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(
                """
                {
                  "propagateApiKey": true,
                  "source": "HEADER",
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "X-My-Api-Key"
                }
                """,
                result,
                true
            );
        }

        @Test
        void should_validate_valid_configuration_without_custom_header() throws JSONException {
            String json = """
                 {
                  "propagateApiKey": false,
                  "enableCustomApiKeyHeader": false
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(
                """
                {
                  "propagateApiKey": false,
                  "source": "HEADER",
                  "enableCustomApiKeyHeader": false,
                  "apiKeyHeader": "X-Gravitee-Api-Key"
                }
                """,
                result,
                true
            );
        }

        @ParameterizedTest
        @ValueSource(strings = { "app_key", "_key", "X_My-Api_Key" })
        void should_validate_api_key_header_containing_underscore(String header) throws JSONException {
            String json = """
                {
                  "propagateApiKey": true,
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "%s"
                }
                """.formatted(header);

            String result = validator.validate(configurationSchema, json);

            JSONAssert.assertEquals(
                """
                {
                  "propagateApiKey": true,
                  "source": "HEADER",
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "%s"
                }
                """.formatted(header),
                result,
                true
            );
        }

        @Test
        void should_not_validate_invalid_api_key_header_pattern() {
            String json = """
                 {
                  "propagateApiKey": true,
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "Invalid Header!"
                }
                """;

            assertThatThrownBy(() -> validator.validate(configurationSchema, json))
                .isInstanceOf(InvalidJsonException.class)
                .hasMessageContaining("$.apiKeyHeader:")
                .hasMessageContaining("does not match the regex pattern");
        }

        @Test
        void should_validate_configuration_with_source_header() throws JSONException {
            String json = """
                {
                  "propagateApiKey": false,
                  "source": "HEADER",
                  "apiKeyHeader": "X-My-Key"
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(json, result, true);
        }

        @Test
        void should_validate_configuration_with_source_bearer() throws JSONException {
            String json = """
                {
                  "propagateApiKey": true,
                  "source": "BEARER"
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(
                """
                {
                  "propagateApiKey": true,
                  "source": "BEARER",
                  "apiKeyHeader": "X-Gravitee-Api-Key"
                }
                """,
                result,
                true
            );
        }

        @Test
        void should_validate_configuration_with_source_query_parameter() throws JSONException {
            String json = """
                {
                  "propagateApiKey": false,
                  "source": "QUERY_PARAMETER"
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(
                """
                {
                  "propagateApiKey": false,
                  "source": "QUERY_PARAMETER",
                  "apiKeyHeader": "X-Gravitee-Api-Key"
                }
                """,
                result,
                true
            );
        }

        @Test
        void should_not_validate_invalid_source_value() {
            String json = """
                {
                  "source": "NOT_A_VALID_SOURCE"
                }
                """;
            assertThatThrownBy(() -> validator.validate(configurationSchema, json))
                .isInstanceOf(InvalidJsonException.class)
                .hasMessageContaining("$.source:");
        }

        @Test
        void should_validate_combined_legacy_and_new_fields() throws JSONException {
            String json = """
                {
                  "propagateApiKey": false,
                  "source": "BEARER",
                  "enableCustomApiKeyHeader": true,
                  "apiKeyHeader": "X-My-Key"
                }
                """;
            String result = validator.validate(configurationSchema, json);
            JSONAssert.assertEquals(json, result, true);
        }
    }
}
