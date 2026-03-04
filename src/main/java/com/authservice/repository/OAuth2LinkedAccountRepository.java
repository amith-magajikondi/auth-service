package com.authservice.repository;

import com.authservice.entity.OAuth2LinkedAccount;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface OAuth2LinkedAccountRepository extends JpaRepository<OAuth2LinkedAccount, Long> {

    Optional<OAuth2LinkedAccount> findByProviderAndProviderId(String provider, String providerId);

    boolean existsByUserIdAndProvider(Long userId, String provider);
}
