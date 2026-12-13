package com.zy.uaa.controller;

import com.zy.uaa.service.UaaService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.util.Map;

@RestController
@RequestMapping
@RequiredArgsConstructor
public class UaaController {

    private final UaaService uaaService;

    // 授权端点  OAuth 2.0授权流程入口
    @GetMapping("/oauth2/authorize")
    public void authorize(HttpServletRequest request,
                          HttpServletResponse response,
                          @RequestParam("client_id") String clientId,
                          @RequestParam("redirect_uri") String redirectUri) throws IOException {
        uaaService.authorize(request, response, clientId, redirectUri);
    }

    // 令牌端点  用授权码交换访问令牌
    @PostMapping("/oauth2/token")
    public Map<String, Object> token(
            @RequestParam("grant_type") String grantType,
            @RequestParam("code") String code,
            @RequestParam("client_id") String clientId,
            @RequestParam("client_secret") String clientSecret) throws NoSuchAlgorithmException {
        return uaaService.code(grantType, code, clientId, clientSecret);
    }

    // 用户信息端点 获取用户基本信息
    @GetMapping("/userinfo")
    public Long userinfo(@RequestHeader(value = "Authorization", required = false) String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "缺少 access_token");
        }
        return uaaService.getUserinfo(authorization.substring(7));
    }

    @PostMapping("/oauth2/refresh")
    public Map<String, Object> refresh(@RequestParam("user_id") Long userId,
                                       @RequestParam("grant_type") String grantType,
                                       @RequestParam("refresh_token") String refreshToken,
                                       @RequestParam("client_id") String clientId) throws NoSuchAlgorithmException {
        return uaaService.refresh(userId, grantType, refreshToken, clientId);
    }

}
