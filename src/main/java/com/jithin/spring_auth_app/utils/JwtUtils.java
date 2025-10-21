package com.jithin.spring_auth_app.utils;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import java.security.Key;
import java.util.Date;


public class JwtUtils {

    private static final Key SECRET = Keys.hmacShaKeyFor("mysecretmysecretmysecretmysecret".getBytes());
    private static final long EXPIRATION_TIME = 86400000; // 1 day

    public static String createJwtToken(String email){
        return Jwts.builder()
                .setSubject(email)
                .signWith(SECRET)
                .setExpiration(new Date(System.currentTimeMillis() + EXPIRATION_TIME))
                .compact();
    }
    public static String validateJwtToken(String token){
        return Jwts.parserBuilder()
                .setSigningKey(SECRET)
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }
}
