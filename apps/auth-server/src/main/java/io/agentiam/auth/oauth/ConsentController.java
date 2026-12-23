package io.agentiam.auth.oauth;

import io.agentiam.security.Scopes;
import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/** 동의 화면. 주소의 값은 {@code state}만 쓰고, 보여 주는 내용은 모두 저장된 요청과 등록된 client에서 읽는다. */
@Controller
class ConsentController {

    static final String PATH = "/oauth2/consent";

    private static final Map<String, String> DESCRIPTIONS = Map.of(
            Scopes.MEMBER_READ, "내 프로필 보기",
            Scopes.MEMBER_PROFILE_UPDATE, "내 프로필 수정");

    record ScopeView(String name, String description) {
    }

    private final AuthorizationStore store;
    private final RegisteredClientRepository clients;
    private final OAuthProperties properties;

    ConsentController(AuthorizationStore store, RegisteredClientRepository clients, OAuthProperties properties) {
        this.store = store;
        this.clients = clients;
        this.properties = properties;
    }

    @GetMapping(PATH)
    String consent(@RequestParam String state, Principal principal, Model model) {
        var asked = store.findByToken(state, new OAuth2TokenType(OAuth2ParameterNames.STATE));
        if (asked == null || !asked.getPrincipalName().equals(principal.getName())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        var client = Objects.requireNonNull(clients.findById(asked.getRegisteredClientId()));
        OAuth2AuthorizationRequest request =
                Objects.requireNonNull(asked.getAttribute(OAuth2AuthorizationRequest.class.getName()));
        List<ScopeView> scopes = request.getScopes().stream().sorted()
                .map(scope -> new ScopeView(scope, DESCRIPTIONS.getOrDefault(scope, scope))).toList();
        model.addAttribute("clientName", client.getClientName());
        model.addAttribute("clientId", client.getClientId());
        model.addAttribute("redirectUri", request.getRedirectUri());
        model.addAttribute("scopes", scopes);
        model.addAttribute("state", state);
        model.addAttribute("delegated", !OAuthClients.isWeb(client));
        model.addAttribute("days", properties.ttl().delegation().toDays());
        return "oauth/consent";
    }
}
