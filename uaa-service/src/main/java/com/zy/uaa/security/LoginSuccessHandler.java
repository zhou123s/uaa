package com.zy.uaa.security;

import com.zy.uaa.service.UaaSessionService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class LoginSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {

    private final UaaSessionService uaaSessionService;

    @Value("${sso.session.timeout}")
    private long sessionTimeout;
    @Value("${sso.session.cookie-name}")
    private String cookieName;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws ServletException, IOException {
        //1. 认证成功，拿到用户名
        String username = authentication.getName();

        //2. 创建Redis全局会话
        String sessionId = uaaSessionService.createSession(username);

        //3. 给response添加uaa_session的cookie
        Cookie cookie = new Cookie(cookieName, sessionId);
        cookie.setHttpOnly(true);
        cookie.setPath("/");
        cookie.setMaxAge((int) sessionTimeout);
        response.addCookie(cookie);

        super.onAuthenticationSuccess(request, response, authentication);
    }
}
