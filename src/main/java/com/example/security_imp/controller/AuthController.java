package com.example.security_imp.controller;
import com.example.security_imp.config.TokenConfig;
import com.example.security_imp.dto.request.LoginRequest;
import com.example.security_imp.dto.request.RegisterUserRequest;
import com.example.security_imp.dto.response.LoginResponse;
import com.example.security_imp.dto.response.RegisterUserResponse;
import com.example.security_imp.model.User;
import com.example.security_imp.repository.UserRepository;

import jakarta.validation.Valid;

import org.springframework.web.bind.annotation.RestController;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserRepository userRepository;

    private final PasswordEncoder passwordEncoder;

    private final AuthenticationManager authenticationManager;

    private final TokenConfig tokenConfig;

    public AuthController(UserRepository userRepository, PasswordEncoder passwordEncoder, AuthenticationManager authenticationManager,TokenConfig tokenConfig) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.tokenConfig = tokenConfig;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request){
     UsernamePasswordAuthenticationToken  userAndPass  = new  UsernamePasswordAuthenticationToken(request.email(), request.password());
     Authentication authentication = authenticationManager.authenticate(userAndPass);
     User user = (User) authentication.getPrincipal();
     String token = tokenConfig.generateToken(user);
     return ResponseEntity.ok(new LoginResponse(token));
    }
 @PostMapping("/register")
    public ResponseEntity<RegisterUserResponse> register(@Valid @RequestBody RegisterUserRequest request){
        User  newUser = new User();

        newUser.setPassword(passwordEncoder.encode(request.password()));
        newUser.setEmail(request.email());
        newUser.setName(request.name());

        userRepository.save(newUser);

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new RegisterUserResponse(newUser.getEmail(), newUser.getName()));

    }


}
