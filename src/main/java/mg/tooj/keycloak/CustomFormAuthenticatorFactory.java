package mg.tooj.keycloak;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;

public class CustomFormAuthenticatorFactory extends UsernamePasswordFormFactory {
    public static final String PROVIDER_ID = "custom-form-authenticator";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new CustomFormAuthenticator();
    }

    @Override
    public String getDisplayType() {
        return "Custom Form Authenticator";
    }

    @Override
    public String getHelpText() {
        return "Validates username and password with additional account status checks";
    }
}
