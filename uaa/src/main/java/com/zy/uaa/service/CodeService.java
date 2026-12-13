package com.zy.uaa.service;

import com.zy.uaa.entity.LoginUser;
import com.zy.uaa.entity.OauthCode;
import com.zy.uaa.mapper.OauthCodeMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class CodeService {

    private final OauthCodeMapper oauthCodeMapper;

    public String generateCode(String clientId, Long userId, String redirectUri) {
        String code = UUID.randomUUID().toString().replace("-", "");
        OauthCode oauthCode = new OauthCode();
        oauthCode.setCode(code);
        oauthCode.setUsed((short) 0);
        oauthCode.setClientId(clientId);
        oauthCode.setUserId(userId);
        oauthCode.setRedirectUri(redirectUri);
        oauthCode.setExpiresTime(LocalDateTime.now().plusMinutes(5));
        oauthCodeMapper.insert(oauthCode);
        return code;
    }
}
