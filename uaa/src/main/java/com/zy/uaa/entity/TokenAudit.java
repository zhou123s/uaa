package com.zy.uaa.entity;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class TokenAudit {

    private Long id;
    private String accessTokenHash;
    private String refreshTokenHash;
    private Long userId;
    private String clientId;
    private LocalDateTime accessTokenIssued;
    private LocalDateTime accessTokenExpires;
    private LocalDateTime refreshTokenIssued;
    private LocalDateTime refreshTokenExpires;
}
