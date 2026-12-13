package com.zy.uaa.entity;

import lombok.Data;

@Data
public class LoginRequest {
    private String tenantId;
    private String username;
    private String password;
}