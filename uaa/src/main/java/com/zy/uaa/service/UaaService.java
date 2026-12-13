package com.zy.uaa.service;

import com.baomidou.mybatisplus.core.toolkit.Wrappers;
import com.zy.uaa.entity.OauthClient;
import com.zy.uaa.entity.OauthCode;
import com.zy.uaa.entity.TokenAudit;
import com.zy.uaa.entity.UaaUser;
import com.zy.uaa.mapper.OauthClientMapper;
import com.zy.uaa.mapper.OauthCodeMapper;
import com.zy.uaa.mapper.TokenAuditMapper;
import com.zy.uaa.mapper.UaaUserMapper;
import com.zy.uaa.util.JwtUtil;
import io.jsonwebtoken.Claims;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URLEncoder;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

@Service
@RequiredArgsConstructor
public class UaaService {

    private final StringRedisTemplate redisTemplate;
    private final OauthCodeMapper oauthCodeMapper;
    private final UaaUserMapper userMapper;
    private final TokenAuditMapper tokenAuditMapper;
    private final OauthClientMapper oauthClientMapper;
    private final ObjectMapper objectMapper;
    private final CodeService codeService;
    private final JwtUtil jwtUtil;
    private final PasswordEncoder passwordEncoder;

    @Value("${uaa.session}")
    private String uaaSession;

    public void authorize(HttpServletRequest request,
                          HttpServletResponse response,
                          String clientId,
                          String redirectUri) throws IOException {

        // 1. 从uaa域名下的Cookie里取session
        String sessionId = null;
        if (request.getCookies() != null) {
            for (Cookie c : request.getCookies()) {
                if (uaaSession.equals(c.getName())) {
                    sessionId = c.getValue();
                    break;
                }
            }
        }
        if (clientId == null || redirectUri == null) {
            // 参数不完整，返回错误
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "参数不完整");
        }
        // 2. 拿 sessionId 查 Redis，验证本地会话是否存在
        if (sessionId == null || redisTemplate.opsForValue().get(uaaSession + ":" + sessionId) == null) {
            // 会话不存在，需要重新登录
            response.sendRedirect("/login.html?client_id=" + clientId
                    + "&redirect_uri=" + URLEncoder.encode(redirectUri, UTF_8)
                    + "&response_type=code");
            return;
        }
        String sessionKey = uaaSession + ":" + sessionId;
        String sessionValue = redisTemplate.opsForValue().get(sessionKey);
        Map<?, ?> map = objectMapper.readValue(sessionValue, Map.class);
        Long userId = ((Number) map.get("user_id")).longValue();
        String code = codeService.generateCode(clientId, userId, redirectUri);

        response.sendRedirect(redirectUri + "?code=" + code);
    }

    // 交换授权码为访问令牌
    public Map<String, Object> code(
            String grantType,
            String code,
            String clientId,
            String clientSecret) throws NoSuchAlgorithmException {
        if (!"authorization_code".equals(grantType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "不支持的授权类型");
        }
        if (code == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "code为空");
        }
        OauthCode oauthCode = oauthCodeMapper.selectOne(
                Wrappers.lambdaQuery(OauthCode.class)
                        .eq(OauthCode::getCode, code));
        if (oauthCode == null) {
            // 处理无效的授权码
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无效的授权码");
        }
        if (oauthCode.getExpiresTime().isBefore(LocalDateTime.now())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权码已过期");
        }
        if (oauthCode.getUsed() == 1) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "授权码已使用");
        }
        // 处理有效的授权码
        if (!oauthCode.getClientId().equals(clientId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "客户端ID不匹配");
        }

        OauthClient oauthClient = oauthClientMapper.selectOne(Wrappers.lambdaQuery(OauthClient.class)
                .eq(OauthClient::getClientId, clientId)
        );
        boolean b = passwordEncoder.matches(clientSecret, oauthClient.getOauthKey());
        if (!b) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "客户端密钥不匹配");
        }

        // 生成访问令牌和刷新令牌
        Long tenantId = getTenantIdByUserId(oauthCode.getUserId());
        String accessToken = jwtUtil.generateAccessToken(oauthCode.getUserId(), tenantId, clientId);
        String refreshToken = jwtUtil.generateRefreshToken(oauthCode.getUserId(), clientId);
        TokenAudit tokenAudit = new TokenAudit();
        tokenAudit.setAccessTokenHash(jwtUtil.sha256(accessToken));
        tokenAudit.setRefreshTokenHash(jwtUtil.sha256(refreshToken));
        tokenAudit.setUserId(oauthCode.getUserId());
        tokenAudit.setClientId(clientId);
        tokenAudit.setAccessTokenIssued(LocalDateTime.now());
        tokenAudit.setAccessTokenExpires(tokenAudit.getAccessTokenIssued().plusSeconds(3600)); // 1 hour
        tokenAudit.setRefreshTokenIssued(LocalDateTime.now());
        tokenAudit.setRefreshTokenExpires(tokenAudit.getRefreshTokenIssued().plusSeconds(604800)); // 1 week
        tokenAuditMapper.insert(tokenAudit);

        // 标记code已使用
        oauthCode.setUsed((short) 1);
        oauthCodeMapper.updateById(oauthCode);

        return Map.of("access_token", accessToken,
                "refresh_token", refreshToken,
                "token_type", "Bearer",
                "expires_in", 3600);
    }


    public Long getTenantIdByUserId(Long userId) {
        UaaUser user = userMapper.selectById(userId);
        return user != null ? user.getTenantId() : null;
    }

    public Long getUserinfo(String accessToken) {
        Claims parse = jwtUtil.parse(accessToken);
        String subject = parse.getSubject();
        return Long.valueOf(subject);
    }

    public Map<String, Object> refresh(Long userId,
                                       String grantType,
                                       String refreshToken,
                                       String clientId) throws NoSuchAlgorithmException {
        if (grantType == null || !grantType.equals("refresh_token")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "grant_type 不正确");
        }
        TokenAudit tokenAudit = tokenAuditMapper.selectOne(
                Wrappers.lambdaQuery(TokenAudit.class)
                        .eq(TokenAudit::getRefreshTokenHash, jwtUtil.sha256(refreshToken)));
        if (tokenAudit == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无该用户登录信息");
        }
        if (tokenAudit.getRefreshTokenHash().equals(jwtUtil.sha256(refreshToken))) {
            // 刷新令牌有效，生成新的访问令牌
            String accessToken = jwtUtil.refreshAccessToken(refreshToken, getTenantIdByUserId(userId));
            tokenAudit.setAccessTokenHash(jwtUtil.sha256(accessToken));
            tokenAudit.setAccessTokenIssued(LocalDateTime.now());
            tokenAudit.setAccessTokenExpires(tokenAudit.getAccessTokenIssued().plusSeconds(3600));
            tokenAuditMapper.updateById(tokenAudit);

            return Map.of("access_token", accessToken,
                    "refresh_token", refreshToken,
                    "token_type", "Bearer",
                    "expires_in", 3600);
        }

        return null;
    }
}
