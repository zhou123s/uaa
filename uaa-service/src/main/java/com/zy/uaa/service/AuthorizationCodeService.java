package com.zy.uaa.service;

import com.zy.uaa.entity.AuthorizationCodeEntity;
import com.zy.uaa.mapper.AuthorizationCodeMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthorizationCodeService {

    private final AuthorizationCodeMapper codeMapper;


    /** 生成授权码并落库（有效期5分钟） */
    public String createCode(Long userId, String clientId, String redirectUri){
        AuthorizationCodeEntity entity = new AuthorizationCodeEntity();
        entity.setCode(UUID.randomUUID().toString().replace("-",""));
        entity.setUsed(0);
        entity.setClientId(clientId);
        entity.setUserId(userId);
        entity.setRedirectUri(redirectUri);
        entity.setExpireTime(LocalDateTime.now().plusMinutes(5));

        codeMapper.insert(entity);
        return entity.getCode();
    }

}
