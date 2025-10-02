package com.example.security_imp.config;
import java.time.Instant;
import java.util.Optional;

import org.springframework.stereotype.Component;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.example.security_imp.model.User;
@Component
public class TokenConfig {

    private String secret = "secret";

    public String generateToken(User user){
        Algorithm algorithm = Algorithm.HMAC256(secret);
        return JWT.create()
        .withClaim("userid", user.getId())
        .withSubject(user.getEmail())
        .withExpiresAt(Instant.now().plusSeconds(86400))
        .withIssuedAt(Instant.now())
        .sign(algorithm);
    }

    public Optional<JwtUserData> validateToken(String token){
        try{
             Algorithm algorithm = Algorithm.HMAC256(secret);
             
             DecodedJWT decodedJWT = JWT.require(algorithm)
             .build().verify(token);

             return Optional.of(JwtUserData.builder()
             .userId(decodedJWT.getClaim("userid").asLong())
                .email(decodedJWT.getSubject())
                .build());
        }catch(JWTVerificationException ex){
            return Optional.empty();
        }
    }
}
