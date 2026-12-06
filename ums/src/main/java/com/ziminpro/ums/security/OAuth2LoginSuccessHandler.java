package com.ziminpro.ums.security;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.security.web.server.authentication.ServerAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import tools.jackson.databind.ObjectMapper;
import com.ziminpro.ums.dao.UmsRepository;
import com.ziminpro.ums.dtos.Roles;
import com.ziminpro.ums.dtos.User;

import reactor.core.publisher.Mono;

@Component 
public class OAuth2LoginSuccessHandler implements ServerAuthenticationSuccessHandler {
    private final UmsRepository umsRepository;
    private final JwtSecurity jwtSecurity;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public OAuth2LoginSuccessHandler(UmsRepository umsRepository, JwtSecurity jwtSecurity){
        this.umsRepository = umsRepository;
        this.jwtSecurity = jwtSecurity;
    }

    @Override
    public Mono<Void> onAuthenticationSuccess(WebFilterExchange webFilterExchange, Authentication authentication) {
        // TODO Auto-generated method stub
        OAuth2User oauthUser = (OAuth2User) authentication.getPrincipal();
        String login = oauthUser.getAttribute("login");
        String email = oauthUser.getAttribute("email");
        if (email == null || email.isBlank()){
            email = (login != null ? login : "github-user") + "@github.local";
        }
        String name = oauthUser.getAttribute("name");
        if (name == null || name.isBlank()){
            name = (login != null ? login : email);
        }
        final String resolvedEmail = email;
        final String resolvedName = name;

        User user = umsRepository.findAllUsers().values().stream()
            .filter(u -> resolvedEmail.equalsIgnoreCase(u.getEmail()))
            .findFirst()
            .orElseGet(()-> provisionNewGitHubUser(resolvedName, resolvedEmail));

        UUID sessionId = umsRepository.openSession(user.getId());

        String token = jwtSecurity.generateToken(user);

        List<String> roleNames = user.getRoles().stream().map(Roles::getRole).toList();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", "200");
        body.put("message", "GitHub OAuth2 authentication successful");
        body.put("token_type", "Bearer");
        body.put("access_token", token);
        body.put("user_id", user.getId().toString());
        body.put("email", user.getEmail());
        body.put("roles", roleNames);
        body.put("session_id", sessionId != null ? sessionId.toString() : null);

        ServerHttpResponse response = webFilterExchange.getExchange().getResponse();
        response.setStatusCode(HttpStatus.OK);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

        try {
            byte[] bytes = objectMapper.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
            DataBuffer buffer = response.bufferFactory().wrap(bytes);
            return response.writeWith(Mono.just(buffer));
        } catch (Exception e) {
            
            return Mono.error(e);
        }

    }
    
    private User provisionNewGitHubUser(String name, String email){
        Map<String, Roles> allRoles = umsRepository.findAllRoles();
        Roles subscriberRole = allRoles.get("SUBSCRIBER");
        User newUser = new User();
        newUser.setName(name);
        newUser.setEmail(email);
        newUser.setPasswordHash("OAUTH2_GITHUB_USER");
        if (subscriberRole != null){
            newUser.addRole(subscriberRole);
        }

        UUID newId = umsRepository.createUser(newUser);
        return umsRepository.findUserByID(newId);

    }
}
