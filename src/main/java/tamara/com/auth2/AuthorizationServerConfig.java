package tamara.com.auth2; // Ensure this matches your exact directory structure

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.boot.ApplicationRunner;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Set;
import java.util.List; // Ensure this import is present
import java.util.UUID;

import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;


@Configuration
@EnableWebSecurity
public class AuthorizationServerConfig {

    // === SECTION 1: CORE SECURITY FILTER CHAINS ===
	@Bean
	@Order(1)
	public SecurityFilterChain authServerSecurityFilterChain(HttpSecurity http) throws Exception {
	    // 1. Explicitly tell this chain to capture all OAuth2 & OpenID Connect endpoints
		http.securityMatcher(new org.springframework.security.web.util.matcher.OrRequestMatcher(
	        new AntPathRequestMatcher("/oauth2/**"),
	        new AntPathRequestMatcher("/.well-known/**")
	    ));

	    // 2. Apply default protocol behaviors
	    OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
	    
	    http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
	        .oidc(Customizer.withDefaults()); // Enable OpenID Connect 1.0
	    
	    http
	        .exceptionHandling(exceptions -> exceptions
	            .defaultAuthenticationEntryPointFor(
	                new LoginUrlAuthenticationEntryPoint("/login"),
	                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
	            )
	        )
	        .csrf(csrf -> csrf.disable()) // Disable for simple dev testing environments
	        .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));

	    return http.build();
	}

    // === SECTION 2: STABLE HYBRID USER & CLIENT REPOSITORIES ===
	@Bean
	@Order(2)
	public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
	    http
	        .authorizeHttpRequests(authorize -> authorize
	            .requestMatchers("/login", "/logout", "/error", "/css/**").permitAll()
	            .anyRequest().authenticated()
	        )
	        .csrf(csrf -> csrf.disable())
	        .formLogin(form -> form
	            .loginPage("/login") // Pushes Spring to intercept and use your custom template handler
	            .permitAll()
	        );

	    return http.build();
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
	    return new BCryptPasswordEncoder(); // Upgrades your database to modern industry standard encryption
	}


    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        // Keeps long term client storage safely inside your database tables
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    @Bean
    public OAuth2AuthorizationService oAuth2AuthorizationService() {
        return new InMemoryOAuth2AuthorizationService();
    }

    @Bean
    public ApplicationRunner initializer(
            RegisteredClientRepository clientRepository, 
            tamara.com.auth2.repository.UserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        return args -> {
            // Seed testing client app
            if (clientRepository.findByClientId("client-app") == null) {
                RegisteredClient oidcClient = RegisteredClient.withId(UUID.randomUUID().toString())
                        .clientId("client-app")
                        .clientSecret(passwordEncoder.encode("client-secret")) // Encrypted client secret
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .redirectUri("https://oidcdebugger.com")
                        .scope(OidcScopes.OPENID)
                        .scope("read")
                        .clientSettings(ClientSettings.builder()
                                .requireAuthorizationConsent(false)
                                .requireProofKey(false)
                                .build())
                        .build();
                clientRepository.save(oidcClient);
                System.out.println(">>> SUCCESS: BCrypt-ENCRYPTED CLIENT REGISTERED IN DATABASE! <<<");
            }

            // Seed modern database user profile
            if (userRepository.findByUsername("tamara").isEmpty()) {
                tamara.com.auth2.model.UserEntity user = new tamara.com.auth2.model.UserEntity();
                user.setUsername("tamara");
                user.setPassword(passwordEncoder.encode("K1ev2oo1")); // Securely encrypted in DB
                user.setRoles(Set.of("ROLE_ADMIN", "ROLE_DEVELOPER"));
                userRepository.save(user);
                System.out.println(">>> DYNAMIC DATABASE USER 'tamara' REGISTERED SUCCESSFULLY! <<<");
            }
        };
    }


    // === SECTION 3: TOKEN CUSTOMIZER (INJECTING CUSTOM JWT CLAIMS) ===
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return context -> {
            if ("access_token".equals(context.getTokenType().getValue())) {
                context.getClaims()
                    .claim("company", "MyCustomEnterprise")
                    .claim("developer", "Tamara")
                    // Change Set.of to List.of to align with standard Jackson array serialization rules
                    .claim("roles", List.of("ADMIN", "DEVELOPER"));
            }
        };
    }

    // === SECTION 4: CRYPTOGRAPHY AND BACKING INFRASTRUCTURE ===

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

    private static KeyPair generateRsaKey() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            return keyPairGenerator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        // Explicitly defines the issuer identity with the numeric IP to bypass Windows localhost blocks
        return AuthorizationServerSettings.builder()
                .issuer("http://127.0.0.1:8080")
                .build();
    }

}