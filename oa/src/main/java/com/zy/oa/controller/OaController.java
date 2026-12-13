package com.zy.oa.controller;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class OaController {

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;

    @Value("${uaa.authorize-url}")
    private String authorizeUrl;

    @Value("${oa.client-id}")
    private String clientId;

    @Value("${oa.redirect-uri}")
    private String redirectUri;

    @Value("${oa.client-secret}")
    private String clientSecret;

    @Value("${uaa.token-url}")
    private String tokenUrl;

    @Value("${oa.session}")
    private String oaSession;

    @Value("${uaa.userinfo-uri}")
    private String userinfoUri;

    // home
    @GetMapping("/home")
    public String home() {
        return "app a 的页面";
    }

    // 应用a的bff接口
    @GetMapping("/check-session")
    public String checkSession() {
        return "Session is valid";
    }

    // 登录重定向接口
    @GetMapping("/login")
    public void login(HttpServletResponse response) throws IOException {
        String redirectUrl = authorizeUrl
                + "?client_id=" + clientId
                + "&redirect_uri=" + redirectUri
                + "&response_type=code"
                + "&scope=read";
        response.sendRedirect(redirectUrl);
    }

    // 回调处理接口
    @GetMapping("/auth/callback")
    public void callback(
            @RequestParam("code") String code,
            HttpServletResponse response) throws IOException {
        Map<String, Object> result = RestClient.create()
                .post()
                .uri(tokenUrl)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(Map.of(
                                "grant_type", "authorization_code",
                                "code", code,
                                "client_id", clientId,
                                "client_secret", clientSecret
                        )
                )
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {
                });
        String accessToken = null;
        if (result != null) {
            accessToken = result.get("access_token").toString();
        }
        if (accessToken == null) {
            throw new RuntimeException("access token 为空");
        }
        // 取userId
        Long userId = RestClient.create().get().uri(userinfoUri)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                .retrieve()
                .body(new ParameterizedTypeReference<Long>() {
                });
        if (userId == null) {
            throw new RuntimeException("user id 为空");
        }

        // 创建本地会话,存储会话信息
        String sessionId = UUID.randomUUID().toString().replace("-", "");
        String sessionKey = oaSession + ":" + sessionId;
        Map<String, Object> sessionValue = Map.of(
                "session_id", sessionId,
                "user_id", userId,
                "access_token", accessToken,
                "refresh_token", result.get("refresh_token"),
                "token_expire_at", System.currentTimeMillis() / 1000
                        + ((Number) result.get("expires_in")).longValue(),
                "create_at", LocalDateTime.now()
        );
        String sessionValueJson = objectMapper.writeValueAsString(sessionValue);

        redisTemplate.opsForValue().set(
                sessionKey,
                sessionValueJson,
                Duration.ofHours(2));
        // 设置cookie 重定向到home
        Cookie cookie = new Cookie(oaSession, sessionId);
        cookie.setHttpOnly(true);
        cookie.setPath("/");
        cookie.setMaxAge(7200);
        cookie.setSecure(false);
        response.addCookie(cookie);

        response.sendRedirect("/api/home");
    }
}
