package io.github.nordix.keycloak.services.keys;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.keycloak.Config;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;

import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

/**
 * Admin REST resource at /admin/realms/{realm}/secrets-provider-realm-keys for the operator-started
 * migration of existing realm keys.
 */
public class RealmKeysMigrationResource {

    private final KeycloakSession session;
    private final RealmModel realm;
    private final AdminPermissionEvaluator auth;

    public RealmKeysMigrationResource(KeycloakSession session, RealmModel realm, AdminPermissionEvaluator auth) {
        this.session = session;
        this.realm = realm;
        this.auth = auth;
    }

    /** Protection state of the realm's protected key components. */
    @GET
    @Path("status")
    @Produces(MediaType.APPLICATION_JSON)
    public List<Map<String, Object>> status() {
        auth.realm().requireViewRealm();
        return RealmKeysMigration.status(realm);
    }

    /** Encrypts the realm's cleartext keys in the request transaction. */
    @POST
    @Path("encrypt")
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, Object> encrypt() {
        auth.realm().requireManageRealm();
        long start = System.nanoTime();
        List<String> updated = RealmKeysMigration.encryptRealm(session, realm);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("realm", realm.getName());
        result.put("updated", updated);
        result.put("millis", (System.nanoTime() - start) / 1_000_000);
        return result;
    }

    /** Encrypts the cleartext keys of all realms, one transaction per realm. Master realm admins only. */
    @POST
    @Path("encrypt-all")
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, Object> encryptAll() {
        if (!Config.getAdminRealm().equals(realm.getName())
                || !Config.getAdminRealm().equals(auth.adminAuth().getRealm().getName())
                || !auth.adminAuth().hasRealmRole(AdminRoles.ADMIN)) {
            throw new ForbiddenException("Requires the admin role of the master realm");
        }
        return RealmKeysMigration.encryptAllRealms(session);
    }
}
