package com.zy.uaa.security;

import com.baomidou.mybatisplus.core.toolkit.Wrappers;
import com.zy.uaa.entity.UaaUser;
import com.zy.uaa.mapper.UaaUserMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UaaUserMapper userMapper;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UaaUser user = userMapper.selectOne(
                Wrappers.lambdaQuery(UaaUser.class)
                        .eq(UaaUser::getName, username));
        if (user == null) {
            throw new UsernameNotFoundException("用户名不存在");
        }

        return User.builder()
                .username(user.getName())
                .password(user.getPassword())
                .roles("USER")
                .build();
    }
}
