package com.securityexpert.nexus.ui2.service.boot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.service.apiaccount.ReadOnlyApiSettings;

/** The settings of the read-only API port as the shipped application.yml gives them. */
class ReadOnlyApiConfigurationTest {

    private final ApplicationContextRunner shipped = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer())
            .withInitializer(context -> context.getBeanFactory().setConversionService(ApplicationConversionService.getSharedInstance()))
            .withBean(ApiAccessRepository.class, () -> mock(ApiAccessRepository.class))
            .withUserConfiguration(ReadOnlyApiConfiguration.class);

    @Test
    void withoutASettingTheClusterNetworksAreNeverACallerAndNoPortIsOpened() {
        assertFalse(ReadOnlyApiSettings.CLUSTER_NETWORKS.isEmpty());
        shipped.run(context -> {
            ReadOnlyApiSettings settings = context.getBean(ReadOnlyApiSettings.class);
            assertEquals(ReadOnlyApiSettings.CLUSTER_NETWORKS, settings.proxyNetworks());
            assertEquals(0, settings.port());
        });
    }

    @Test
    void anEmptySettingDoesNotSwitchTheProxyCheckOff() {
        for (String empty : List.of("", " ", " , ")) {
            shipped.withPropertyValues("UI2_READ_API_PROXY_NETWORKS=" + empty).run(context -> assertEquals(
                    ReadOnlyApiSettings.CLUSTER_NETWORKS, context.getBean(ReadOnlyApiSettings.class).proxyNetworks()));
        }
    }

    @Test
    void aSettingReplacesTheClusterNetworks() {
        shipped.withPropertyValues("UI2_READ_API_PROXY_NETWORKS=192.0.2.0/24, 198.51.100.0/24").run(context -> assertEquals(
                List.of("192.0.2.0/24", "198.51.100.0/24"), context.getBean(ReadOnlyApiSettings.class).proxyNetworks()));
    }
}
