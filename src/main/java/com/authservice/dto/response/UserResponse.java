package com.authservice.dto.response;

import lombok.*;
import java.time.LocalDateTime;
import java.util.List;

@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class UserResponse {
    private Long id;
    private String email;
    private String firstName;
    private String lastName;
    private String profilePicture;
    private boolean emailVerified;
    private List<String> roles;
    private List<String> permissions;
    private LocalDateTime createdAt;
}
