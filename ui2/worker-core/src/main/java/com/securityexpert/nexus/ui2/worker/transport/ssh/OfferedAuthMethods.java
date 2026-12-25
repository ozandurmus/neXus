package com.securityexpert.nexus.ui2.worker.transport.ssh;

import com.jcraft.jsch.Session;
import com.jcraft.jsch.UserAuthNone;

/**
 * The library's {@code none} request, keeping the method list the server answers with for a {@link PasswordQuestionLogin},
 * so a refused login can name the offered methods without reading the library's exception message. Public because the
 * library creates it by class name ({@code userauth.none}).
 */
public final class OfferedAuthMethods extends UserAuthNone {

    @Override
    public boolean start(Session session) throws Exception {
        boolean authenticated = super.start(session);
        if (session.getUserInfo() instanceof PasswordQuestionLogin login) {
            login.offered(getMethods());
        }
        return authenticated;
    }
}
