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
package io.gravitee.resource.oauth2.generic.configuration;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.gravitee.plugin.annotation.ConfigurationEvaluator;
import io.gravitee.plugin.configurations.http.HttpClientOptions;
import io.gravitee.plugin.configurations.http.HttpProxyOptions;
import io.gravitee.plugin.configurations.ssl.SslOptions;
import io.gravitee.resource.api.ResourceConfiguration;
import io.gravitee.secrets.api.annotation.Secret;
import jakarta.validation.constraints.Pattern;
import lombok.AccessLevel;
import lombok.Data;
import lombok.Setter;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author Titouan COMPIEGNE (titouan.compiegne at graviteesource.com)
 * @author GraviteeSource Team
 */
@ConfigurationEvaluator
@Data
public class OAuth2ResourceConfiguration implements ResourceConfiguration {

    private String authorizationServerUrl;
    private String introspectionEndpoint;
    private String authorizationServerMetadataEndpoint;

    private String tokenExchangeEndpoint;

    @Setter(AccessLevel.NONE)
    private boolean useSystemProxy;

    @Pattern(regexp = "GET|POST")
    private String introspectionEndpointMethod;

    private String userInfoEndpoint;
    private String userInfoEndpointMethod;

    @Secret
    private String clientId;

    @Secret
    private String clientSecret;

    private boolean useClientAuthorizationHeader;
    private String clientAuthorizationHeaderName;
    private String clientAuthorizationHeaderScheme;
    private boolean tokenIsSuppliedByQueryParam;
    private String tokenQueryParamName;
    private boolean tokenIsSuppliedByHttpHeader;
    private String tokenHeaderName;
    private boolean tokenIsSuppliedByFormUrlEncoded;
    private String tokenFormUrlEncodedName;
    private String scopeSeparator;
    private String userClaim;

    @JsonProperty("http")
    private HttpClientOptions httpClientOptions = new HttpClientOptions();

    @JsonProperty("proxy")
    private HttpProxyOptions httpProxyOptions = new HttpProxyOptions();

    @JsonProperty("ssl")
    @Setter(AccessLevel.NONE)
    private SslOptions sslOptions = defaultSslOptions();

    public void setSslOptions(SslOptions sslOptions) {
        // Without an ssl block, certificates and hostnames are verified. Disabling either check requires an explicit ssl block.
        this.sslOptions = sslOptions == null ? defaultSslOptions() : sslOptions;
    }

    private static SslOptions defaultSslOptions() {
        return SslOptions.builder().trustAll(false).hostnameVerifier(true).build();
    }

    public void setUseSystemProxy(boolean useSystemProxy) {
        this.useSystemProxy = useSystemProxy;
        // smooth migration: older versions of the plugin didn't have the httpProxyOptions property,
        // so we simply set the httpProxyOptions.enabled and httpProxyOptions.setUseSystemProxy property
        // to avoid huge data migration.
        if (useSystemProxy) {
            this.httpProxyOptions.setEnabled(true);
            this.httpProxyOptions.setUseSystemProxy(true);
        }
    }
}
