package com.zy.uaa.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import com.zy.uaa.entity.OAuthClientEntity;

@Mapper
public interface OAuthClientMapper extends BaseMapper<OAuthClientEntity> {
}
