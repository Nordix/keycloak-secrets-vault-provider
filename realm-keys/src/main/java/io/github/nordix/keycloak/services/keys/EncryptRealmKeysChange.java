package io.github.nordix.keycloak.services.keys;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.connections.jpa.updater.liquibase.ThreadLocalSessionContext;
import org.keycloak.models.KeycloakSession;

import liquibase.change.custom.CustomSqlChange;
import liquibase.database.Database;
import liquibase.database.jvm.JdbcConnection;
import liquibase.exception.CustomChangeException;
import liquibase.exception.ValidationErrors;
import liquibase.resource.ResourceAccessor;
import liquibase.statement.DatabaseFunction;
import liquibase.statement.SqlStatement;
import liquibase.statement.core.RawParameterizedSqlStatement;
import liquibase.statement.core.UpdateStatement;
import liquibase.structure.core.Table;

/**
 * Liquibase change that encrypts the key material of existing generated realm keys.
 *
 * It implements {@link CustomSqlChange} rather than CustomTaskChange, so the work is returned as SQL statements.
 * Liquibase executes them in the changeset transaction, or writes them to the SQL file when Keycloak runs with
 * migration-strategy=manual.
 *
 * Encryption is not implemented yet. For each row that would be encrypted, a no-op
 * {@code UPDATE COMPONENT_CONFIG SET VALUE=VALUE WHERE ID='...'} is returned, so the statement count and the
 * exported SQL can be checked without writing key material anywhere.
 */
public class EncryptRealmKeysChange implements CustomSqlChange {

    private static Logger logger = Logger.getLogger(EncryptRealmKeysChange.class);

    /**
     * For testing failure handling only, not a supported option. "generate" fails before any statement is returned,
     * as an OpenBao error would. "execute" appends a failing statement after the updates.
     */
    static final String FAIL_ENV = "KC_SECRETS_PROVIDER_MIGRATION_FAIL";

    private String confirmationMessage = "";

    @Override
    public SqlStatement[] generateStatements(Database database) throws CustomChangeException {
        KeycloakSession session = ThreadLocalSessionContext.getCurrentSession();
        logger.debugf("generateStatements: thread=%s session=%s keysScope.transitKey=%s",
                Thread.currentThread().getName(), session != null,
                Config.scope("keys", RealmKeyProtection.CONFIG_PROVIDER).get("transit-key"));

        String fail = System.getenv(FAIL_ENV);
        if ("generate".equals(fail)) {
            throw new CustomChangeException("Simulated failure while preparing realm key encryption");
        }

        String component = table(database, "COMPONENT");
        String componentConfig = table(database, "COMPONENT_CONFIG");
        Connection connection = ((JdbcConnection) database.getConnection()).getWrappedConnection();

        List<SqlStatement> statements = new ArrayList<>();
        String select = "SELECT cc.ID, c.REALM_ID, c.PROVIDER_ID, c.NAME, cc.NAME FROM " + component + " c JOIN "
                + componentConfig + " cc ON cc.COMPONENT_ID = c.ID WHERE c.PROVIDER_TYPE = ?";
        try (PreparedStatement st = connection.prepareStatement(select)) {
            st.setString(1, "org.keycloak.keys.KeyProvider");
            try (ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    String providerId = rs.getString(3);
                    String field = rs.getString(5);
                    ProtectedKeyField protectedField = ProtectedKeyField.forProvider(providerId);
                    if (protectedField == null || !field.equals(protectedField.name())) {
                        continue;
                    }
                    String configId = rs.getString(1);
                    logger.infof("Realm key to encrypt: realm=%s provider=%s component=%s field=%s",
                            rs.getString(2), providerId, rs.getString(4), field);
                    // UpdateStatement inlines values in the manual-mode SQL export; a raw parameterized
                    // statement would be exported with unusable '?' placeholders.
                    statements.add(new UpdateStatement(null, null, database.correctObjectName("COMPONENT_CONFIG", Table.class))
                            .addNewColumnValue("VALUE", new DatabaseFunction("VALUE"))
                            .setWhereClause("ID=?")
                            .addWhereParameter(configId));
                }
            }
        } catch (SQLException e) {
            throw new CustomChangeException("Failed to read realm keys", e);
        }

        if ("execute".equals(fail)) {
            statements.add(new RawParameterizedSqlStatement("UPDATE SIMULATED_MISSING_TABLE SET X = 1"));
        }

        confirmationMessage = "Encrypted " + statements.size() + " realm key fields";
        return statements.toArray(new SqlStatement[0]);
    }

    private static String table(Database database, String name) {
        return database.escapeTableName(null, database.getDefaultSchemaName(),
                database.correctObjectName(name, Table.class));
    }

    @Override
    public String getConfirmationMessage() {
        return confirmationMessage;
    }

    @Override
    public void setUp() {
    }

    @Override
    public void setFileOpener(ResourceAccessor resourceAccessor) {
    }

    @Override
    public ValidationErrors validate(Database database) {
        return new ValidationErrors();
    }
}
