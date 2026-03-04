package com.authservice.security.oauth2;

import com.authservice.entity.AuditLog;
import com.authservice.service.AuditService;
import com.authservice.service.RefreshTokenService;
import com.authservice.util.JwtUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Map;

@Component
@RequiredArgsConstructor
@Slf4j
public class OAuth2AuthenticationSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final JwtUtil jwtUtil;
    private final RefreshTokenService refreshTokenService;
    private final AuditService auditService;

    @Value("${app.oauth2.authorized-redirect-uris[0]:http://localhost:3000/oauth2/redirect}")
    private String defaultRedirectUri;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException {

        CustomOAuth2User oAuth2User = (CustomOAuth2User) authentication.getPrincipal();
        var user = oAuth2User.getUser();

        Map<String, Object> claims = Map.of(
                "roles", user.getRoles().stream().map(r -> r.getName()).toList(),
                "permissions", user.getPermissionNames()
        );

        String accessToken = jwtUtil.generateAccessToken(user.getEmail(), claims);
        String refreshToken = refreshTokenService.createRefreshToken(user, request);

        auditService.log(user, AuditLog.Action.OAUTH2_LOGIN, request, "OAuth2 login", true);

        String redirectUri = UriComponentsBuilder.fromUriString(defaultRedirectUri)
                .queryParam("token", accessToken)
                .queryParam("refreshToken", refreshToken)
                .build().toUriString();

        getRedirectStrategy().sendRedirect(request, response, redirectUri);
    }
}
