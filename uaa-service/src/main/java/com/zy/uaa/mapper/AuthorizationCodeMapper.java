package com.zy.uaa.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import com.zy.uaa.entity.AuthorizationCodeEntity;

@Mapper
public interface AuthorizationCodeMapper extends BaseMapper<AuthorizationCodeEntity> {
}
