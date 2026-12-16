package com.example.session;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * VULNERABLE BY DESIGN. This is the file you fix in the lab.
 *
 * <p>Spring Security's defaults are secure; this config deliberately switches
 * four of them OFF so you can see what each protects:</p>
 * <ul>
 *   <li>{@code sessionFixation().none()} - the session id is NOT rotated on
 *       login, so a planted anonymous id becomes the authenticated id
 *       (session fixation, CWE-384).</li>
 *   <li>{@code invalidateHttpSession(false)} + {@code clearAuthentication(false)}
 *       - logout leaves the server-side session alive (CWE-613).</li>
 *   <li>no session timeout configured here (see application.properties: the
 *       vulnerable build uses a very long idle timeout and has no absolute
 *       timeout) (CWE-613).</li>
 *   <li>{@code csrf.disable()} - any other site can POST on the user's behalf
 *       (CSRF, CWE-352).</li>
 * </ul>
 *
 * <p>The fixed version lives in {@code answers/solution/SecurityConfig.java}.</p>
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
                .invalidateHttpSession(false)   // BUG (CWE-613): session survives logout
                .clearAuthentication(false))    // BUG (CWE-613): auth stays in context
            .sessionManagement(session -> session
                .sessionFixation(fix -> fix.none()))  // BUG (CWE-384): id not rotated at login
            .csrf(csrf -> csrf.disable());            // BUG (CWE-352): CSRF protection off
        return http;
    }

    /**
     * One in-memory lab user. {@code {noop}} means the password is stored in
     * cleartext - acceptable ONLY for this throwaway local lab, never in
     * production (see Module 08 for real credential storage).
     */
    @Bean
    public InMemoryUserDetailsManager userDetailsService() {
        UserDetails alice = User.withUsername("alice")
                .password("{noop}password")
                .roles("USER")
                .build();
        return new InMemoryUserDetailsManager(alice);
    }
}
