package com.ziminpro.ums.security;

import java.nio.charset.StandardCharsets;

import java.util.List;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;

import org.springframework.stereotype.Service;

import com.ziminpro.ums.dtos.Roles;
import com.ziminpro.ums.dtos.User;

import io.jsonwebtoken.security.Keys;
import java.util.Date;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;


@Service 
public class JwtSecurity {
    
    private final SecretKey signingKey;
    private final String issuer;
    private final long expirationMs;

    public JwtSecurity(
            @Value("${jwt.secret}") String secret,
            @Value("${jwt.issuer}") String issuer,
            @Value("${jwt.expiration-ms}") long expirationMs) {
        this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.issuer = issuer;
        this.expirationMs = expirationMs;

    }

    public String generateToken(User user){
        Date now = new Date();
        Date expiry = new Date(now.getTime() + expirationMs);
        List<String> roleNames = user.getRoles().stream().map(Roles::getRole).toList();

        return Jwts.builder()
            .issuer(issuer)
            .subject(user.getId().toString())
            .claim("email", user.getEmail())
            .claim("role", roleNames)
            .issuedAt(now)
            .expiration(expiry)
            .signWith(signingKey, Jwts.SIG.HS256)
            .compact();
    }

    public Claims validateAndParse(String token) throws JwtException{
        return Jwts.parser()
                .verifyWith(signingKey)
                .requireIssuer(issuer)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    
}
