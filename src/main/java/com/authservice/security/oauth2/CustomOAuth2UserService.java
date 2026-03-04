package com.authservice.security.oauth2;

import com.authservice.entity.*;
import com.authservice.repository.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.*;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class CustomOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final OAuth2LinkedAccountRepository linkedAccountRepository;

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = delegate.loadUser(userRequest);

        String registrationId = userRequest.getClientRegistration().getRegistrationId();
        OAuth2UserInfo userInfo = extractUserInfo(registrationId, oAuth2User.getAttributes());

        User user = processOAuthUser(registrationId, userInfo);

        return new CustomOAuth2User(oAuth2User, user);
    }

    private User processOAuthUser(String provider, OAuth2UserInfo userInfo) {
        // Check if linked account exists
        return linkedAccountRepository
                .findByProviderAndProviderId(provider, userInfo.getId())
                .map(linked -> linked.getUser())
                .orElseGet(() -> {
                    // Check if user exists with same email
                    return userRepository.findByEmail(userInfo.getEmail())
                            .map(existingUser -> linkAccount(existingUser, provider, userInfo))
                            .orElseGet(() -> createNewOAuthUser(provider, userInfo));
                });
    }

    private User linkAccount(User user, String provider, OAuth2UserInfo userInfo) {
        if (!linkedAccountRepository.existsByUserIdAndProvider(user.getId(), provider)) {
            OAuth2LinkedAccount linked = OAuth2LinkedAccount.builder()
                    .user(user)
                    .provider(provider)
                    .providerId(userInfo.getId())
                    .email(userInfo.getEmail())
                    .build();
            linkedAccountRepository.save(linked);
            log.info("Linked {} account to existing user: {}", provider, user.getEmail());
        }
        return user;
    }

    private User createNewOAuthUser(String provider, OAuth2UserInfo userInfo) {
        Role userRole = roleRepository.findByName("ROLE_USER")
                .orElseThrow(() -> new RuntimeException("Default role not found"));

        User user = User.builder()
                .email(userInfo.getEmail())
                .firstName(userInfo.getFirstName())
                .lastName(userInfo.getLastName())
                .profilePicture(userInfo.getPicture())
                .emailVerified(true)
                .roles(Set.of(userRole))
                .build();

        userRepository.save(user);

        OAuth2LinkedAccount linked = OAuth2LinkedAccount.builder()
                .user(user)
                .provider(provider)
                .providerId(userInfo.getId())
                .email(userInfo.getEmail())
                .build();
        linkedAccountRepository.save(linked);

        log.info("Created new user from {} OAuth2: {}", provider, user.getEmail());
        return user;
    }

    private OAuth2UserInfo extractUserInfo(String registrationId, Map<String, Object> attrs) {
        return switch (registrationId.toLowerCase()) {
            case "google" -> new GoogleOAuth2UserInfo(attrs);
            case "github" -> new GithubOAuth2UserInfo(attrs);
            default -> throw new OAuth2AuthenticationException("Unsupported provider: " + registrationId);
        };
    }
}
