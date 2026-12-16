package com.example.session;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * FIXED version. Drop this in over lab/.../SecurityConfig.java.
 *
 * <p>Every change restores a secure Spring Security default that the vulnerable
 * config switched off:</p>
 * <ul>
 *   <li>CWE-384: {@code sessionFixation().changeSessionId()} rotates the id at
 *       login, so a planted anonymous id cannot become authenticated.</li>
 *   <li>CWE-613: {@code invalidateHttpSession(true)} + {@code clearAuthentication(true)}
 *       + {@code deleteCookies("JSESSIONID")} fully tear down the session at
 *       logout. (Idle + absolute timeouts are handled in application.properties
 *       and {@link AbsoluteTimeoutFilter}.)</li>
 *   <li>CWE-352: CSRF protection is left ON (synchronizer token), the default.</li>
 *   <li>Concurrency: {@code maximumSessions(1)} limits one account to one live
 *       session at a time.</li>
 * </ul>
 */
@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/whoami").permitAll()
                .anyRequest().authenticated())
            .formLogin(form -> form
                .loginProcessingUrl("/login")
                .permitAll())
            .logout(logout -> logout
                .logoutUrl("/logout")
                .invalidateHttpSession(true)     // FIX (CWE-613): destroy server session
                .clearAuthentication(true)       // FIX (CWE-613): clear security context
                .deleteCookies("JSESSIONID")     // FIX: tell the browser to drop the id
                .logoutSuccessUrl("/?loggedout"))
            .sessionManagement(session -> session
                .sessionFixation(fix -> fix.changeSessionId())  // FIX (CWE-384): rotate id
                .maximumSessions(1))                            // one live session per user
            // CSRF protection ON by default (FIX, CWE-352). Shown for clarity.
            .csrf(Customizer.withDefaults());
        return http;
    }

    @Bean
    public InMemoryUserDetailsManager userDetailsService() {
        UserDetails alice = User.withUsername("alice")
                .password("{noop}password")   // lab only; see Module 08 for real storage
                .roles("USER")
                .build();
        return new InMemoryUserDetailsManager(alice);
    }
}
