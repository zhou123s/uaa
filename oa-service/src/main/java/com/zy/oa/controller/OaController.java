package com.zy.oa.controller;


import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping
@RequiredArgsConstructor
public class OaController {

    private final StringRedisTemplate redisTemplate;

    @Value("${sso.client-id}")
    private String clientId;

    @Value("${sso.uaa.token-url}")
    private String tokenUrl;
    /**
     * 应用A 的 BFF 接口
     * 用户登录成功后才能看到内容；未登录会被 SsoLoginFilter 拦下
     */
    @GetMapping("/home")
    public String home() {
        return "OA 首页，登录成功";
    }


    @GetMapping("/api/auth/callback")
    public void callback(@RequestParam("code") String code,
                         @RequestParam("state") String state,
                         HttpServletResponse response) throws IOException {
        String stateKey = "sso.oa.state:" + state;
        if (!Boolean.TRUE.equals(redisTemplate.hasKey(stateKey))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "state 无效");
        }
        redisTemplate.delete(stateKey);

        // ② 用 code 换 token（服务器间调用）
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("code", code);
        form.add("client_id", clientId);
        Map<?, ?> result = RestClient.create().post()
                .uri(tokenUrl)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(Map.class);

        // ③ 创建 OA 本地 session
        String username = (String) result.get("username");
        String sessionId = UUID.randomUUID().toString();
        redisTemplate.opsForValue().set(
                "sso:oa:session:" + sessionId,
                username,
                Duration.ofMinutes(30));

        // ④ 种 Cookie
        Cookie cookie = new Cookie("oa_session", sessionId);
        cookie.setHttpOnly(true);
        cookie.setPath("/");
        cookie.setMaxAge(1800);
        response.addCookie(cookie);

        // ⑤ 回到 /home
        response.sendRedirect("/home");
    }
}
