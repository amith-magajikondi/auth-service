package com.authservice.controller;

import com.authservice.dto.response.ApiResponse;
import com.authservice.entity.AuditLog;
import com.authservice.service.AuditService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/audit")
@RequiredArgsConstructor
public class AuditController {

    private final AuditService auditService;

    @GetMapping
    @PreAuthorize("hasAuthority('audit:read')")
    public ApiResponse<Page<AuditLog>> getAllLogs(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        Pageable pageable = PageRequest.of(page, size);
        return ApiResponse.ok("Audit logs retrieved", auditService.getAllAuditLogs(pageable));
    }

    @GetMapping("/users/{userId}")
    @PreAuthorize("hasAuthority('audit:read')")
    public ApiResponse<Page<AuditLog>> getUserLogs(
            @PathVariable Long userId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        Pageable pageable = PageRequest.of(page, size);
        return ApiResponse.ok("User audit logs", auditService.getUserAuditLogs(userId, pageable));
    }
}
