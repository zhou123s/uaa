package com.zy.uaa.controller;

import com.baomidou.mybatisplus.core.toolkit.Wrappers;
import com.zy.uaa.entity.AuthorizationCodeEntity;
import com.zy.uaa.entity.UaaUser;
import com.zy.uaa.mapper.AuthorizationCodeMapper;
import com.zy.uaa.mapper.UaaUserMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

@RestController
@RequiredArgsConstructor
public class TokenController {

    private final AuthorizationCodeMapper codeMapper;
    private final UaaUserMapper userMapper;
    private final StringRedisTemplate redisTemplate;

    @PostMapping("/oauth2/token")
    public Map<String, Object> token(
            @RequestParam("code") String code,
            @RequestParam("client_id") String clientId) {

        // 1. 查授权码
        AuthorizationCodeEntity entity = codeMapper.selectOne(
                Wrappers.lambdaQuery(AuthorizationCodeEntity.class)
                        .eq(AuthorizationCodeEntity::getCode, code));

        // 2. 校验：存在 / 未使用 / 未过期 / client 匹配
        if (entity == null
                || entity.getUsed() == 1
                || entity.getExpireTime().isBefore(LocalDateTime.now())
                || !clientId.equals(entity.getClientId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权码无效");
        }

        // 3. 标记已使用（一次性，防重放）
        entity.setUsed(1);
        codeMapper.updateById(entity);

        // 4. 通过 userId 查用户名
        UaaUser user = userMapper.selectById(entity.getUserId());

        // 5. 生成 access_token，存 Redis（引用式令牌）
        String accessToken = UUID.randomUUID().toString().replace("-", "");
        redisTemplate.opsForValue().set(
                "sso:uaa:token:" + accessToken,
                user.getName(),
                Duration.ofMinutes(30));

        // 6. 返回（username 是简化做法，方便 OA 建本地会话）
        return Map.of(
                "access_token", accessToken,
                "token_type", "Bearer",
                "expires_in", 1800,
                "username", user.getName());
    }
}