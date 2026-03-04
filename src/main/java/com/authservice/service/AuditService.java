package com.authservice.service;

import com.authservice.entity.AuditLog;
import com.authservice.entity.User;
import com.authservice.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuditService {

    private final AuditLogRepository auditLogRepository;

    @Async
    public void log(User user, AuditLog.Action action, HttpServletRequest request,
                    String details, boolean success) {
        AuditLog log = AuditLog.builder()
                .user(user)
                .email(user != null ? user.getEmail() : null)
                .action(action)
                .ipAddress(extractIp(request))
                .userAgent(request != null ? request.getHeader("User-Agent") : null)
                .details(details)
                .success(success)
                .build();
        auditLogRepository.save(log);
    }

    @Async
    public void logByEmail(String email, AuditLog.Action action, HttpServletRequest request,
                           String details, boolean success) {
        AuditLog log = AuditLog.builder()
                .email(email)
                .action(action)
                .ipAddress(extractIp(request))
                .userAgent(request != null ? request.getHeader("User-Agent") : null)
                .details(details)
                .success(success)
                .build();
        auditLogRepository.save(log);
    }

    public Page<AuditLog> getUserAuditLogs(Long userId, Pageable pageable) {
        return auditLogRepository.findByUserIdOrderByCreatedAtDesc(userId, pageable);
    }

    public Page<AuditLog> getAllAuditLogs(Pageable pageable) {
        return auditLogRepository.findAllByOrderByCreatedAtDesc(pageable);
    }

    private String extractIp(HttpServletRequest request) {
        if (request == null) return null;
        String xff = request.getHeader("X-Forwarded-For");
        return (xff != null && !xff.isEmpty()) ? xff.split(",")[0].trim() : request.getRemoteAddr();
    }
}
