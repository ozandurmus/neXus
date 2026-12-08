package com.securityexpert.nexus.ui2.service.boot;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.service.security.AuditRequestContextFilter;

/** Registers {@link AuditRequestContextFilter} for every request, ahead of the Spring Security chain (order -100). */
@Configuration
public class AuditRequestContextConfiguration {

    private static final int BEFORE_SECURITY_FILTER_CHAIN = -101;

    @Bean
    public FilterRegistrationBean<AuditRequestContextFilter> auditRequestContextFilter() {
        var registration = new FilterRegistrationBean<>(new AuditRequestContextFilter());
        registration.addUrlPatterns("/*");
        registration.setOrder(BEFORE_SECURITY_FILTER_CHAIN);
        return registration;
    }
}
