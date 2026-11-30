package com.securityexpert.nexus.ui2.service.systemlog;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Supplier;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqEstateNameRepository;
import com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity;
import com.securityexpert.nexus.ui2.service.privacy.EstateDictionarySource;
import com.securityexpert.nexus.ui2.service.privacy.FreeTextEstate;
import com.securityexpert.nexus.ui2.service.privacy.HmacKeyProvider;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Wires the serials and principal names the aiview free-text masking uses ({@link FreeTextEstate}). The principals are
 * the USER column group of {@code JooqEstateNameRepository}: policy change authors, local logins and the failover
 * requesters, approvers and releasers Overwatch stored. A name typed into free text that no stored principal column
 * holds stays unrecognised (accepted residual, PO 2026-11-30). Only serials and
 * principals: policy, rule and object names are ordinary words often enough that matching them in every response would
 * over-mask, and addresses and hostnames already have their own rules. The device read is the system-log view's own
 * ({@code SystemLogReadConfiguration#estateIdentities}); the principal names come from those columns, through
 * the same shape and generic-word filters as {@link EstateNameCatalog}, plus a stop list of month and weekday names:
 * a principal shorter than three characters, without a letter, numeric, address-like, id-like, made only of generic
 * words (for example {@code admin} or {@code root}) or a calendar word is not matched and stays visible (documented
 * residual; matching it would over-mask ordinary text).
 */
@Configuration(proxyBeanMethods = false)
public class FreeTextEstateConfiguration {

    private static final Set<String> CALENDAR_WORDS = Set.of("january", "february", "march", "april", "may", "june", "july",
            "august", "september", "october", "november", "december", "monday", "tuesday", "wednesday", "thursday",
            "friday", "saturday", "sunday");

    @Bean
    public FreeTextEstate freeTextEstate(HmacKeyProvider keys, DeviceRepository devices,
            DevicePlatformFactsRepository platformFacts, TopologyNamePseudonymizer names, TransactionBoundary transactions) {
        return create(keys.getSecretKey(),
                SystemLogReadConfiguration.estateIdentities(devices, platformFacts, names),
                () -> new JooqEstateNameRepository(transactions).flatNames().stream()
                        .filter(f -> f.category() == JooqEstateNameRepository.Category.USER)
                        .map(JooqEstateNameRepository.FlatName::value).toList());
    }

    /** Serials from the device identities and eligible administrator names, as one keyed dictionary source. */
    static FreeTextEstate create(byte[] privacyKey, Supplier<List<EstateIdentity>> deviceIdentities,
            Supplier<List<String>> administratorNames) {
        Set<String> generic = EstateNameCatalog.genericVocabulary();
        Supplier<List<EstateIdentity>> identities = () -> {
            List<EstateIdentity> out = new ArrayList<>();
            for (EstateIdentity identity : deviceIdentities.get()) {
                if (identity.kind() == EstateIdentity.Kind.SERIAL) out.add(identity);
            }
            EstateNameCatalog.Collector users = new EstateNameCatalog.Collector(generic);
            for (String name : administratorNames.get()) users.add(name, EstateNameCatalog.Kind.USER);
            for (EstateIdentity user : users.names) {
                if (!CALENDAR_WORDS.contains(user.value().toLowerCase(Locale.ROOT))) out.add(user);
            }
            return out;
        };
        return new FreeTextEstate(new EstateDictionarySource(privacyKey, identities, Duration.ofSeconds(30)));
    }
}
