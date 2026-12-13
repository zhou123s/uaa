package com.zy.uaa.entity;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class OauthCode {

    private Long id;
    private String code;
    private Short used;
    private String clientId;
    private Long userId;
    private String redirectUri;
    private LocalDateTime expiresTime;
}
