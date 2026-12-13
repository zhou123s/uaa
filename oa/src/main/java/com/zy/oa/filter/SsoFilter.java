package com.zy.oa.filter;


import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Set;

@Component
@RequiredArgsConstructor
public class SsoFilter extends OncePerRequestFilter {

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;

    @Value("${oa.session}")
    private String oaSession;

    @Value("${uaa.refresh-url}")
    private String refreshUrl;

    @Value("${oa.client-id}")
    private String clientId;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws IOException, ServletException {
        // 1. 从应用A域名下的Cookie里取 app_a_session
        String sessionId = null;
        if (request.getCookies() != null) {
            for (Cookie c : request.getCookies()) {
                if (oaSession.equals(c.getName())) {
                    sessionId = c.getValue();
                    break;
                }
            }
        }

        // 2. 拿 sessionId 查 Redis，验证本地会话是否存在
        if (sessionId == null || redisTemplate.opsForValue().get(oaSession + ":" + sessionId) == null) {
            // 3. 没登录 → 302 重定向到登录接口（或直接到 UAA 授权端点）
            response.sendRedirect("/api/login");   // /api/login 再 302 到 UAA /oauth2/authorize
            return;
        }

        // 查询token是否过期
        String sessionValueJson = redisTemplate.opsForValue().get(oaSession + ":" + sessionId);
        Map<String, Object> map = objectMapper.readValue(sessionValueJson, Map.class);
        long expireAt = ((Number) map.get("token_expire_at")).longValue();
        if (System.currentTimeMillis() / 1000 >= expireAt) {
            // token 已过期
            MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
            form.add("user_id", String.valueOf(map.get("user_id")));
            form.add("grant_type", "refresh_token");
            form.add("refresh_token", (String) map.get("refresh_token"));
            form.add("client_id", clientId);
            Map<String, Object> result = RestClient.create().post()
                    .uri(refreshUrl)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(new ParameterizedTypeReference<Map<String, Object>>() {
                    });
            if (result == null) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "刷新令牌无效");
            }
            map.put("access_token", result.get("access_token"));
            map.put("token_expire_at", System.currentTimeMillis() / 1000
                    + ((Number) result.get("expires_in")).longValue());
            String updatedSessionValueJson = objectMapper.writeValueAsString(map);
            redisTemplate.opsForValue().set(
                    oaSession + ":" + sessionId,
                    updatedSessionValueJson,
                    Duration.ofHours(2));
        }
        chain.doFilter(request, response);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) throws ServletException {
        String path = request.getServletPath();
        return Set.of("/api/auth/callback", "/api/check-session", "/api/login")
                .stream()
                .anyMatch(p -> path.startsWith(p.replace("**", "")));
    }
}
