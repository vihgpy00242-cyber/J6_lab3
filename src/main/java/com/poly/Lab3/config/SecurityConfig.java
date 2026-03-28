package com.poly.Lab3.config;

import jakarta.servlet.http.HttpSession;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.stereotype.Component;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    // Tài khoản cục bộ để test
    @Bean
    public UserDetailsService userDetailsService(PasswordEncoder pe) {
        String password = pe.encode("123");
        UserDetails user1 = User.withUsername("user@gmail.com").password(password).roles("USER").build();
        UserDetails user2 = User.withUsername("admin@gmail.com").password(password).roles("ADMIN").build();
        return new InMemoryUserDetailsManager(user1, user2);
    }

    // --- ĐOẠN BỔ SUNG: BEAN 'auth' CHO THYMELEAF ---
    @Bean("auth")
    public Object authService() {
        return new Object() {
            public boolean isAuthenticated() {
                Authentication auth = SecurityContextHolder.getContext().getAuthentication();
                return auth != null && auth.isAuthenticated() &&
                        !"anonymousUser".equals(auth.getPrincipal());
            }
        };
    }
    // ----------------------------------------------

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()).cors(cors -> cors.disable());

        // Phân quyền mức URL (để trống cho @PreAuthorize xử lý)
        http.authorizeHttpRequests(req -> req.anyRequest().permitAll());

        // Cấu hình Form Login
        http.formLogin(config -> {
            config.loginPage("/login/form");
            config.loginProcessingUrl("/login/check");
            config.defaultSuccessUrl("/", true);
            config.failureUrl("/login/failure");
            config.permitAll();
        });

        // Cấu hình OAuth2 (Google)
        http.oauth2Login(login -> {
            login.loginPage("/login/form");
            login.permitAll();

            login.successHandler((request, response, authentication) -> {
                DefaultOidcUser user = (DefaultOidcUser) authentication.getPrincipal();
                String username = user.getEmail();
                String role = "OAUTH";

                UserDetails newUser = User.withUsername(username).password("{noop}").roles(role).build();
                Authentication newauth = new UsernamePasswordAuthenticationToken(newUser, null, newUser.getAuthorities());
                SecurityContextHolder.getContext().setAuthentication(newauth);

                HttpSession session = request.getSession();
                String attr = "SPRING_SECURITY_SAVED_REQUEST";
                DefaultSavedRequest req = (DefaultSavedRequest) session.getAttribute(attr);
                String redirectUrl = (req == null) ? "/" : req.getRedirectUrl();
                response.sendRedirect(redirectUrl);
            });
        });

        http.logout(config -> {
            config.logoutUrl("/logout");
            config.logoutSuccessUrl("/login/form");
            config.permitAll();
        });

        return http.build();
    }
}