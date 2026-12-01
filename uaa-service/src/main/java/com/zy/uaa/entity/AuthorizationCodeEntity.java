package com.zy.uaa.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDateTime;

/** 授权码表（对应 oauth_code 表） */
@Getter
@Setter
@TableName("oauth_code")
public class AuthorizationCodeEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private String code;

    /** 0未使用 1已使用 */
    private Integer used;

    private String clientId;

    /** 授权用户ID（图中是 user_id，不是用户名） */
    private Long userId;

    private String redirectUri;

    private LocalDateTime expireTime;
}
