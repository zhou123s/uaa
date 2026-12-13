package com.zy.uaa.entity;

import lombok.Data;

@Data
public class UaaUser {

    private Long id;
    private String username;
    private String nickName;
    private String phone;
    private String password;
    private Long tenantId;
    private Integer status;
}
