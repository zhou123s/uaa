package com.zy.uaa.service;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class UaaSessionService {

    private final StringRedisTemplate redisTemplate;

    @Value("${sso.session.timeout}")
    private long sessionTimeout;

    public String createSession(String username) {
        String sessionId = UUID.randomUUID().toString();
        redisTemplate.opsForValue().set(
                "sso:uaa:session:" + sessionId,
                username,
                Duration.ofSeconds(sessionTimeout)
        );
        return sessionId;
    }

    /**
     * 从 Redis 取全局会话对应的用户名，无效返回 null
     */
    public String getSessionUsername(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        return redisTemplate.opsForValue().get("sso:uaa:session:" + sessionId);
    }

    /**
     * 校验全局会话是否有效
     */
    public boolean validateSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        return Boolean.TRUE.equals(redisTemplate.hasKey("sso:uaa:session:" + sessionId));
    }
}
