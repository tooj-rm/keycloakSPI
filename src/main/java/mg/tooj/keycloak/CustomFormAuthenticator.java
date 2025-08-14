package mg.tooj.keycloak;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.events.Errors;
import org.keycloak.models.UserModel;

public class CustomFormAuthenticator extends UsernamePasswordForm {
    public static final Logger log = Logger.getLogger(CustomFormAuthenticator.class);


    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        // Check for cancel
        if (formData.containsKey("cancel")) {
            context.cancelLogin();
            return;
        }

        String username = formData.getFirst("username");
        log.infof("Starting authentication for user: %s", username);

        UserModel user = findUser(context, username);

        if(isBruteForceProtected(context, user)) {
            handleTemporaryLockout(context, user);
            return;
        }

        super.action(context);
    }

    private UserModel findUser(AuthenticationFlowContext context, String username) {
        UserModel user = context.getSession().users()
                .getUserByUsername(context.getRealm(), username);

        if (user == null && context.getRealm().isLoginWithEmailAllowed()) {
            user = context.getSession().users()
                    .getUserByEmail(context.getRealm(), username);
        }

        return user;
    }

    private boolean isBruteForceProtected(AuthenticationFlowContext context, UserModel user) {
        return context.getRealm().isBruteForceProtected() &&
                context.getProtector().isTemporarilyDisabled(context.getSession(), context.getRealm(), user);
    }

    private void handleTemporaryLockout(AuthenticationFlowContext context, UserModel user) {
        log.infof("User is temporarily locked out: %s", user);
        // Create challenge response
        Response challenge = context.form()
                .setError(Errors.USER_TEMPORARILY_DISABLED)
                .createForm("login.ftl");

        // Fire event and challenge
        context.getEvent()
                .user(user)
                .error(Errors.USER_TEMPORARILY_DISABLED);

        context.failureChallenge(AuthenticationFlowError.USER_TEMPORARILY_DISABLED, challenge);
    }
}
