package com.zy.uaa.controller;

import com.baomidou.mybatisplus.core.toolkit.Wrappers;
import com.zy.uaa.entity.AuthorizationCodeEntity;
import com.zy.uaa.entity.OAuthClientEntity;
import com.zy.uaa.entity.UaaUser;
import com.zy.uaa.mapper.OAuthClientMapper;
import com.zy.uaa.mapper.UaaUserMapper;
import com.zy.uaa.service.AuthorizationCodeService;
import com.zy.uaa.service.UaaSessionService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Arrays;
import java.util.Map;

@RestController
@RequestMapping
@RequiredArgsConstructor
public class UaaController {

    private final UaaSessionService uaaSessionService;
    private final AuthorizationCodeService authorizationCodeService;
    private final OAuthClientMapper clientMapper;
    private final UaaUserMapper userMapper;

    @Value("${sso.session.cookie-name}")
    private String cookieName;

    /**
     * 授权端点占位：本步只验证"登录后能进来"，下步做参数校验+授权码
     */
    @GetMapping("/oauth2/authorize")
    public void authorize(
            @RequestParam("response_type") String responseType,
            @RequestParam("client_id") String clientId,
            @RequestParam("redirect_uri") String redirectUri,
            @RequestParam("state") String state,
            HttpServletRequest request,
            HttpServletResponse response
    ) throws IOException {
        //1. 校验授权类型
        if (!"code".equals(responseType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "暂不支持该授权类型");
        }

        // 2. 查客户端（图中 oauth_client 表）+ 校验状态和回调地址
        OAuthClientEntity client = clientMapper.selectOne(
                Wrappers.lambdaQuery(OAuthClientEntity.class)
                        .eq(OAuthClientEntity::getClientId, clientId));

        if (client == null || client.getStatus() != 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "非法客户端");
        }
        if (!client.getAddress().equals(redirectUri)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "非法回调地址");
        }
        if (state == null || state.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "state 不能为空");
        }

        String sessionId = getCookieValue(request, cookieName);
        if (!uaaSessionService.validateSession(sessionId)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "全局会话无效");
        }

        String username = uaaSessionService.getSessionUsername(sessionId);
        UaaUser user = userMapper.selectOne(
                Wrappers.lambdaQuery(UaaUser.class)
                        .eq(UaaUser::getName, username));

        String code = authorizationCodeService.createCode(
                user.getId(), clientId, redirectUri
        );

        String redirectUrl = UriComponentsBuilder
                .fromUriString(redirectUri)
                .queryParam("code", code)
                .queryParam("state", state)
                .build()
                .toUriString();

        response.sendRedirect(redirectUrl);
    }


    private String getCookieValue(HttpServletRequest request, String cookieName) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        return Arrays.stream(cookies)
                .filter(c -> cookieName.equals(c.getName()))
                .map(Cookie::getValue)
                .findFirst()
                .orElse(null);
    }
}
