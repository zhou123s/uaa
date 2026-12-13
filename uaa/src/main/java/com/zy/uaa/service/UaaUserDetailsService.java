package com.zy.uaa.service;

import com.baomidou.mybatisplus.core.toolkit.Wrappers;
import com.zy.uaa.entity.LoginUser;
import com.zy.uaa.entity.UaaUser;
import com.zy.uaa.mapper.UaaUserMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UaaUserDetailsService implements UserDetailsService {

    private final UaaUserMapper uaaUserMapper;

    @Override
    public UserDetails loadUserByUsername(String loginKey) {

        String[] arr = loginKey.split(":");
        String tenantCode = arr[0];
        String username = arr[1];

        // 1. 根据租户 + 用户名查数据库
        UaaUser user = uaaUserMapper.selectOne(
                Wrappers.lambdaQuery(UaaUser.class)
                        .eq(UaaUser::getTenantId, tenantCode)
                        .eq(UaaUser::getUsername, username)
        );

        if (user == null) {
            throw new UsernameNotFoundException("用户不存在");
        }

        if (user.getStatus() == 0) {
            throw new DisabledException("账号已禁用");
        }

        // 2. 返回给 Spring Security
        // 注意：这里返回的是数据库里的“加密密码”，不是明文密码
        return new LoginUser(
                user.getId(),
                user.getTenantId(),
                user.getUsername(),
                user.getPassword()
        );
    }
}
