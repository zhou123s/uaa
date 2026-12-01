package com.zy.oa.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class SsoLoginFilter extends OncePerRequestFilter {

    private final StringRedisTemplate redisTemplate;

    String authorizeUrl = "http://localhost:8080/oauth2/authorize";
    @Value("${sso.client-id}")
    private String clientId;

    @Value("${sso.callback-url}")
    private String callbackUrl;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {

        //1.先拿到cookie中的sessionId
        String sessionId = getCookieValue(request, "oa_session");

        //2.判断sessionId是否存在
        if (sessionId != null) {
            Boolean exist = redisTemplate.hasKey("sso:oa:session:" + sessionId);

            if (Boolean.TRUE.equals(exist)){
                chain.doFilter(request,response);
                return;
            }
        }
        //3.sessionId不存在或者过期，按照没有统一处理
        //3.1 生成随机串state ，防止被盗用请求
        String state = UUID.randomUUID().toString().replace("-","");
        //4. 将state存入redis 5分钟有效
        redisTemplate.opsForValue().set(
                "sso.oa.state:"+state,
                "1",
                Duration.ofMinutes(5)
        );


        String redirectUrl = UriComponentsBuilder
                .fromUriString(authorizeUrl)
                .queryParam("response_type","code")
                .queryParam("client_id",clientId)
                .queryParam("redirect_uri",callbackUrl)
                .queryParam("state",state)
                .build()
                .encode()
                .toUriString();

        response.sendRedirect(redirectUrl);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request){
        return "/api/auth/callback".equals(request.getServletPath());
    }

    private String getCookieValue(HttpServletRequest request, String cookieName) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        return Arrays.stream(cookies)
                .filter(cookie -> cookieName.equals(cookie.getName()))
                .map(Cookie::getValue)
                .findFirst()
                .orElse(null);
    }
}
