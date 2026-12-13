package com.zy.uaa.util;

import com.zy.uaa.service.UaaService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.Generated;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;

@Component
public class JwtUtil {

    @Value("${uaa.jwt.secret}")
    private String key;

    @Value("${uaa.jwt.access-expire-seconds}")
    private long accessExpireSeconds;

    @Value("${uaa.jwt.refresh-expire-seconds}")
    private long refreshExpireSeconds;

    /**
     * 获取密钥
     */
    private SecretKey secretKey() {
        return Keys.hmacShaKeyFor(key.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 签发 access_token：带上 userId、tenantId、clientId，无状态
     */
    public String generateAccessToken(Long userId, Long tenantId, String clientId) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(String.valueOf(userId))          // 用户 id
                .claim("tenantId", tenantId)              // 租户 id
                .claim("clientId", clientId)              // 客户端
                .claim("type", "access")                  // 令牌类型
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(accessExpireSeconds)))
                .signWith(secretKey())                            // HS512 签名
                .compact();
    }

    /**
     * 签发 refresh_token：只放 userId 和类型，有效期更长
     */
    public String generateRefreshToken(Long userId, String clientId) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(String.valueOf(userId))
                .claim("clientId", clientId)
                .claim("type", "refresh")
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(refreshExpireSeconds)))
                .signWith(secretKey())
                .compact();
    }

    /**
     * 解析并校验签名、过期时间；失败抛异常
     */
    public Claims parse(String token) {
        return Jwts.parser()
                .verifyWith(secretKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    /**
     * 计算 SHA-256 哈希值
     */
    public String sha256(String token) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(token.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * 刷新场景：校验是不是 refresh 类型，然后换新 access_token
     */
    public String refreshAccessToken(String refreshToken, Long tenantId) {
        Claims claims = parse(refreshToken);
        if (!"refresh".equals(claims.get("type", String.class))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "不是 refresh_token");
        }
        return generateAccessToken(
                Long.valueOf(claims.getSubject()),
                tenantId,
                claims.get("clientId", String.class));
    }

}
