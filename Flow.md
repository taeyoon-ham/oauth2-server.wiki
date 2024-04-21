# Flow
* Configuration
```java

	/**
	 * 인증서버를 위한 기본 구성
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
		OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
		http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
			.oidc(Customizer.withDefaults());
		http
			.csrf(AbstractHttpConfigurer::disable)
			.formLogin(AbstractHttpConfigurer::disable)
			.exceptionHandling((exceptions) -> exceptions
				.defaultAuthenticationEntryPointFor(
					new LoginUrlAuthenticationEntryPoint("/login"),
					new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
				)
				.accessDeniedHandler(new CustomAccessDeniedHandler())
			);

		return http.build();
	}


	// Resource Server 를 위한 셋팅
	@Bean
	@Order(1)
	public SecurityFilterChain resourceSecurityFilterChain(HttpSecurity http) throws Exception {
		// @formatter:off
		http
			.authorizeHttpRequests((authorize) -> authorize
				.requestMatchers(HttpMethod.GET, "/connect/**").permitAll()
				.requestMatchers(HttpMethod.POST, "/connect/**").permitAll()
				.requestMatchers("/**").permitAll()
				.anyRequest().authenticated()
			)
			// Accept access tokens for User Info and/or Client Registration
			.oauth2ResourceServer((resourceServer) -> resourceServer
				.jwt(Customizer.withDefaults())
			)
			.headers(headers -> headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::disable))
			.formLogin(formLogin -> formLogin.failureHandler(new CustomFormLoginFailureHandler()));
		// @formatter:on

		return http.build();
	}

	@Bean
	public WebSecurityCustomizer webSecurityCustomizer() {
		// 정적 리소스 spring security 대상에서 제외
		return (web) -> web
			.ignoring()
			.requestMatchers("/webjars/**")
			.requestMatchers("/assets/**")
			.requestMatchers(
				AntPathRequestMatcher.antMatcher("/chrome.css.map")
			)
			.requestMatchers(
				PathRequest.toStaticResources().atCommonLocations()
			);
	}


	// Resource Owner in memory
	@Bean
	public UserDetailsService userDetailsService() {
		// @formatter:off
		UserDetails userDetails = User.withDefaultPasswordEncoder()
			.username("user")
			.password("password")
			.roles("USER")
			.build();
		// @formatter:on

		return new InMemoryUserDetailsManager(userDetails);
	}


	// 액세스 토큰 서명을 위한 인스턴스입니다 .
	@Bean
	public JWKSource<SecurityContext> jwkSource() {
		KeyPair keyPair = generateRsaKey();
		RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
		RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
		RSAKey rsaKey = new RSAKey.Builder(publicKey)
			.privateKey(privateKey)
			.keyID(UUID.randomUUID().toString())
			.build();
		JWKSet jwkSet = new JWKSet(rsaKey);
		return new ImmutableJWKSet<>(jwkSet);
	}

	// 위 항목 을 생성하는 데 사용된 시작 시 생성된 키가 있는 인스턴스입니다
	@Bean
	@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
	private static KeyPair generateRsaKey() {
		KeyPair keyPair;
		try {
			KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
			keyPairGenerator.initialize(2048);
			keyPair = keyPairGenerator.generateKeyPair();
		}
		catch (Exception ex) {
			throw new IllegalStateException(ex);
		}
		return keyPair;
	}

	// 서명된 액세스 토큰을 디코딩하기 위한 인스턴스입니다 .
	@Bean
	public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
		return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
	}
```
* 위와 같이 설정을 하게 되면 Authorization Server 용 9개 Resource Server 용 1개의 Filter 가 추가된다.
  - OAuth2AuthorizationServerMetadataEndpointFilter
  - OAuth2AuthorizationEndpointFilter
  - OAuth2DeviceVerificationEndpointFilter
  - NimbusJwkSetEndpointFilter
  - OAuth2ClientAuthenticationFilter
  - BearerTokenAuthenticationFilter (Resource Server 용)
  - OAuth2TokenRevocationEndpointFilter
  - OAuth2TokenEndpointFilter
  - OAuth2TokenIntrospectionEndpointFilter
  - OAuth2DeviceAuthorizationEndpointFilter

## Authorization Server
### OAuth2ClientAuthenticationFilter
* client_id, client_secret 검증
#### ClientSecretAuthenticationProvider
* client_id, client_secret, token 검증 및 저장 로직
* OAuth2AuthorizationService : client_id, client_secret, token 검색, 저장 interface
  - InMemoryOAuth2AuthorizationService
  - JdbcOAuth2AuthorizationService
    - db schema : org/springframework/security/oauth2/server/authorization/oauth2-authorization-schema.sql
  - JdbcOAuth2AuthorizationService 를 customizing 함. (JPA 와 연동하기 위해)
    - OAuth2AuthorizationServiceImpl

* RegisteredClientRepository : client 추가, 저장 interface
  - InMemoryRegisteredClientRepository
  - JdbcRegisteredClientRepository
    - db schema : org/springframework/security/oauth2/server/authorization/client/oauth2-registered-client-schema.sql
  - JdbcRegisteredClientRepository 를 customizing 함. (JPA 와 연동하기 위해)
    - OAuth2RegisteredClientServiceImpl

### OAuth2AuthorizationEndpointFilter
* 고객동의 화면 출력 / 동의 저장
* authorization code 발급
#### OAuth2AuthorizationCodeRequestAuthenticationProvider
* resource owner 로그인상태 체크, 동의 정보 확인/저장/redirect
* OAuth2AuthorizationService : client_id, client_secret, token 검색, 저장 interface
  - InMemoryOAuth2AuthorizationService
  - JdbcOAuth2AuthorizationService
    - db schema : org/springframework/security/oauth2/server/authorization/oauth2-authorization-schema.sql
  - JdbcOAuth2AuthorizationService 를 customizing 함. (JPA 와 연동하기 위해)
    - OAuth2AuthorizationServiceImpl

* RegisteredClientRepository : client 추가, 저장 interface
  - InMemoryRegisteredClientRepository
  - JdbcRegisteredClientRepository
    - db schema : org/springframework/security/oauth2/server/authorization/client/oauth2-registered-client-schema.sql
  - JdbcRegisteredClientRepository 를 customizing 함. (JPA 와 연동하기 위해)
    - OAuth2RegisteredClientServiceImpl

#### OAuth2AuthorizationConsentAuthenticationProvider
* 동의정보 조회 / 저장, access token 발행
* OAuth2AuthorizationConsentService : 동의정보 조회 / 저장 interface
  - InMemoryOAuth2AuthorizationConsentService
  - JdbcOAuth2AuthorizationConsentService
    - db schema : org/springframework/security/oauth2/server/authorization/oauth2-authorization-consent-schema.sql
  - JdbcOAuth2AuthorizationConsentService 를 customizing 함. (JPA 와 연동하기 위해)
    - OAuth2AuthorizationConsentServiceImpl


### OAuth2TokenEndpointFilter
* access token, refresh token, id token 발행
#### OAuth2AuthorizationCodeAuthenticationProvider
* authorization code 검증, access token, refresh token, id token 발행
* OAuth2AccessTokenGenerator : token 생성

#### OAuth2RefreshTokenAuthenticationProvider
* refresh token 검증, access token, refresh token, id token 발행
* OAuth2AccessTokenGenerator : token 생성

# Customizing
* OAuth2AuthorizationService, OAuth2AuthorizationConsentService, RegisteredClientRepository 구현체인 JdbcOAuth2AuthorizationService, JdbcOAuth2AuthorizationConsentService, JdbcRegisteredClientRepository 를 참고하여 구현하면 됨.

![화면 캡처 2024-04-21 232854](https://github.com/taeyoon-ham/oauth2-server/assets/165914588/ceceda88-a26d-4cfc-9e1b-6eec92049ae2)
