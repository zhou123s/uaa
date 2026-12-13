package com.zy.uaa.controller;

import com.zy.uaa.entity.LoginRequest;
import com.zy.uaa.entity.LoginUser;
import com.zy.uaa.entity.OauthCode;
import com.zy.uaa.mapper.OauthCodeMapper;
import com.zy.uaa.service.CodeService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.apache.ibatis.javassist.NotFoundException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/uaa")
@RequiredArgsConstructor
public class UaaLoginController {

    private final AuthenticationManager authenticationManager;
    private final StringRedisTemplate redisTemplate;
    private final CodeService codeService;
    private final ObjectMapper objectMapper;

    @Value("${uaa.session}")
    private String uaaSession;

    @PostMapping("/login")
    public Map<String, Object> login(@RequestParam("clientId") String clientId,
                                     @RequestParam("redirectUri") String redirectUri,
                                     @RequestParam(name = "responseType", required = false) String responseType,
                                     @RequestBody LoginRequest request,
                                     HttpServletResponse response) throws IOException {

        if (!"code".equals(responseType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不是code格式");
        }
        // 1. 构造 Spring Security 认证对象
        UsernamePasswordAuthenticationToken token =
                new UsernamePasswordAuthenticationToken(
                        request.getTenantId() + ":" + request.getUsername(),
                        request.getPassword()
                );

        // 2. 交给 Spring Security 认证
        Authentication authentication = authenticationManager.authenticate(token);

        // 3. 认证成功后，拿到当前登录用户
        LoginUser loginUser = (LoginUser) authentication.getPrincipal();

        if (loginUser == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "用户不存在");
        }
        // 4.创建 UAA 全局会话 uaa_session，存 Redis
        String sessionId = UUID.randomUUID().toString().replace("-", "");
        String sessionKey = uaaSession + ":" + sessionId;
        Map<String, Object> sessionValue = Map.of(
                "session_id", sessionId,
                "user_id", loginUser.getUserId(),
                "tenant_id", loginUser.getTenantId(),
                "username", loginUser.getUsername(),
                "login_time", LocalDateTime.now(),
                "expire_at", LocalDateTime.now().plusHours(2)
        );
        String sessionValueJson = objectMapper.writeValueAsString(sessionValue);
        redisTemplate.opsForValue().set(
                sessionKey,
                sessionValueJson,
                Duration.ofHours(2)
        );
        // 5. 创建授权码，存mysql
        String code = codeService.generateCode(clientId, loginUser.getUserId(), redirectUri);

        // 6. 写cookie
        Cookie cookie = new Cookie(uaaSession, sessionId);
        cookie.setHttpOnly(true);
        cookie.setSecure(false);
        cookie.setPath("/");
        cookie.setMaxAge(7200);
        response.addCookie(cookie);
        return Map.of("redirectUrl", redirectUri + "?code=" + code);
    }
}