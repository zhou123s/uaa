package com.zy.uaa.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Getter;
import lombok.Setter;

/** oauth客户端表（对应 oauth_client 表） */
@Getter
@Setter
@TableName("oauth_client")
public class OAuthClientEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private String appName;

    private String clientId;

    /** 1启用 0停用 */
    private Integer status;

    private Integer accessTokenSecond;

    /** 客户端密钥（BCrypt 密文） */
    private String oauthKey;

    private String mode;

    /** 回调地址 */
    private String address;

    private Integer refreshTokenSecond;

    private Long tenantId;
}
