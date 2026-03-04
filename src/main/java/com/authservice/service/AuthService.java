package com.authservice.service;

import com.authservice.dto.request.LoginRequest;
import com.authservice.dto.request.RegisterRequest;
import com.authservice.dto.response.AuthResponse;
import com.authservice.entity.AuditLog;
import com.authservice.entity.Role;
import com.authservice.entity.User;
import com.authservice.exception.AuthException;
import com.authservice.exception.UserAlreadyExistsException;
import com.authservice.repository.RoleRepository;
import com.authservice.repository.UserRepository;
import com.authservice.util.JwtUtil;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private static final int MAX_FAILED_ATTEMPTS = 5;

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;
    private final RefreshTokenService refreshTokenService;
    private final TokenBlacklistService tokenBlacklistService;
    private final AuditService auditService;

    @Transactional
    public AuthResponse register(RegisterRequest request, HttpServletRequest httpRequest) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new UserAlreadyExistsException("Email already registered: " + request.getEmail());
        }

        Role userRole = roleRepository.findByName("ROLE_USER")
                .orElseThrow(() -> new RuntimeException("Default role not found"));

        User user = User.builder()
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .firstName(request.getFirstName())
                .lastName(request.getLastName())
                .emailVerified(false)
                .roles(Set.of(userRole))
                .build();

        userRepository.save(user);
        auditService.log(user, AuditLog.Action.REGISTER, httpRequest, "New registration", true);

        return buildAuthResponse(user, httpRequest);
    }

    @Transactional
    public AuthResponse login(LoginRequest request, HttpServletRequest httpRequest) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> {
                    auditService.logByEmail(request.getEmail(), AuditLog.Action.LOGIN_FAILED,
                            httpRequest, "User not found", false);
                    return new AuthException("Invalid credentials");
                });

        if (user.isAccountLocked()) {
            throw new LockedException("Account is locked. Contact support.");
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
            );
        } catch (BadCredentialsException e) {
            handleFailedLogin(user, httpRequest);
            throw new AuthException("Invalid credentials");
        }

        // Reset failed attempts on success
        userRepository.resetFailedAttempts(user.getEmail());
        auditService.log(user, AuditLog.Action.LOGIN, httpRequest, "Successful login", true);

        return buildAuthResponse(user, httpRequest);
    }

    @Transactional
    public AuthResponse refreshToken(String rawRefreshToken, HttpServletRequest httpRequest) {
        String tokenHash = refreshTokenService.hashToken(rawRefreshToken);
        User user = refreshTokenService.validateAndRotate(rawRefreshToken, null, httpRequest).getUser();

        auditService.log(user, AuditLog.Action.TOKEN_REFRESH, httpRequest, "Token rotated", true);
        return buildAuthResponse(user, httpRequest);
    }

    @Transactional
    public void logout(String accessToken, Long userId, HttpServletRequest httpRequest) {
        // Blacklist the access token for its remaining lifetime
        try {
            Date expiry = jwtUtil.extractExpiration(accessToken);
            long ttl = expiry.getTime() - System.currentTimeMillis();
            if (ttl > 0) {
                tokenBlacklistService.blacklist(accessToken, ttl);
            }
        } catch (Exception ignored) {}

        // Revoke all refresh tokens
        refreshTokenService.revokeAllUserTokens(userId);

        User user = userRepository.findById(userId).orElse(null);
        auditService.log(user, AuditLog.Action.LOGOUT, httpRequest, "Logged out", true);
    }

    private AuthResponse buildAuthResponse(User user, HttpServletRequest httpRequest) {
        Map<String, Object> claims = Map.of(
                "roles", user.getRoles().stream().map(r -> r.getName()).toList(),
                "permissions", user.getPermissionNames()
        );

        String accessToken = jwtUtil.generateAccessToken(user.getEmail(), claims);
        String refreshToken = refreshTokenService.createRefreshToken(user, httpRequest);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtUtil.getAccessTokenExpiryMs() / 1000)
                .email(user.getEmail())
                .fullName(user.getFullName())
                .roles(user.getRoles().stream().map(r -> r.getName()).toList())
                .build();
    }

    private void handleFailedLogin(User user, HttpServletRequest request) {
        userRepository.incrementFailedAttempts(user.getEmail());
        auditService.log(user, AuditLog.Action.LOGIN_FAILED, request, "Bad credentials", false);

        if (user.getFailedAttempts() + 1 >= MAX_FAILED_ATTEMPTS) {
            user.setAccountLocked(true);
            user.setLockedAt(LocalDateTime.now());
            userRepository.save(user);
            auditService.log(user, AuditLog.Action.ACCOUNT_LOCKED, request, "Too many failed attempts", false);
        }
    }
}
