package com.zy.uaa.entity;

import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@TableName("sys_user")
public class UaaUser {

    @TableId
    private Long id;

    private String name;

    private String nickName;

    private String phone;

    /** BCrypt 密文 */
    private String password;

    private Long tenantId;
}
