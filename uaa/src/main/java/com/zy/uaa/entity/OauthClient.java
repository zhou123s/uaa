package com.zy.uaa.entity;

import lombok.Data;

@Data
public class OauthClient {

    private Long id;
    private String appName;
    private String clientId;
    private Integer status;
    private Integer accessTokenSecond;
    private String oauthKey;
    private String mode;
    private String address;
    private Integer refreshTokenSecond;
    private Long tenantId;
}
