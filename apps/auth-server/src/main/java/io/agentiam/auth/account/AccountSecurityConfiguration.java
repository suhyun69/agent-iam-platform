package io.agentiam.auth.account;

import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.observability.TraceIds;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.NullRequestCache;
import tools.jackson.databind.json.JsonMapper;

/**
 * 가입, 로그인, 관리 API의 보안. 신원은 로그인한 session뿐이다. bearer 토큰을 읽는 필터가 없으므로 어떤 토큰을 보내도
 * 로그인하지 않은 요청이다.
 */
@Configuration(proxyBeanMethods = false)
class AccountSecurityConfiguration {

    static final String MANAGEMENT = "/api/v1/me/**";
    static final String AUTHORIZE = "/oauth2/authorize";

    private final JsonMapper json;
    private final TraceIds traceIds;
    private final RedirectStrategy redirect = new DefaultRedirectStrategy();
    private final HttpSessionRequestCache savedRequests = new HttpSessionRequestCache();

    AccountSecurityConfiguration(JsonMapper json, TraceIds traceIds) {
        this.json = json;
        this.traceIds = traceIds;
    }

    @Bean
    @Order(3)
    SecurityFilterChain accountSecurity(HttpSecurity http, Accounts accounts) throws Exception {
        return http.securityMatcher(AccountPages.LOGIN, AccountPages.SIGNUP, MANAGEMENT)
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.GET, AccountPages.LOGIN, AccountPages.SIGNUP).permitAll()
                        .requestMatchers(HttpMethod.POST, AccountPages.LOGIN, AccountPages.SIGNUP).permitAll()
                        .anyRequest().authenticated())
                .authenticationManager(passwordLogin(accounts))
                .formLogin(login -> login
                        .loginPage(AccountPages.LOGIN)
                        .usernameParameter("email")
                        .successHandler(this::loggedIn)
                        .failureHandler(this::loginFailed))
                .logout(AbstractHttpConfigurer::disable)
                // API 요청을 저장하면 로그인한 뒤 JSON으로 이동한다.
                .requestCache(cache -> cache.requestCache(new NullRequestCache()))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint((request, response, e) -> unauthenticated(response))
                        .accessDeniedHandler(this::denied))
                // form-action은 넣지 않는다. 로그인에서 client의 redirect URI까지 이어지는 이동을 브라우저가 막는다.
                .headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")))
                .addFilterAfter(new ActiveAccountFilter(accounts, this::write), AuthorizationFilter.class)
                .build();
    }

    /** bean으로 만들지 않는다. 다른 체인의 인증에 섞이지 않게 한다. */
    private static ProviderManager passwordLogin(Accounts accounts) {
        // 계정이 없어도 hash를 한 번 비교해 걸리는 시간을 맞춘다.
        var provider = new DaoAuthenticationProvider(accounts::loadForLogin);
        provider.setPasswordEncoder(Passwords.ENCODER);
        // 정지 여부는 비밀번호가 맞은 뒤에 본다. 먼저 보면 응답 시간으로 정지된 계정을 알 수 있다.
        provider.setPreAuthenticationChecks(account -> { });
        provider.setPostAuthenticationChecks(new AccountStatusUserDetailsChecker());
        return new ProviderManager(provider);
    }

    /** 로그인하기 전에 가려던 인가 요청으로만 돌아간다. 경로를 고정하므로 다른 주소로 보낼 수 없다. */
    private void loggedIn(HttpServletRequest request, HttpServletResponse response, Authentication member)
            throws IOException {
        var target = AccountPages.LOGIN;
        if (savedRequests.getRequest(request, response) instanceof DefaultSavedRequest saved
                && HttpMethod.GET.matches(saved.getMethod()) && AUTHORIZE.equals(saved.getRequestURI())
                && saved.getQueryString() != null) {
            target = AUTHORIZE + "?" + saved.getQueryString();
        }
        savedRequests.removeRequest(request, response);
        redirect.sendRedirect(request, response, target);
    }

    /**
     * 없는 이메일, 틀린 비밀번호, 정지된 계정을 구별하지 않는다. 기본 구현은 예외를 session에 저장하고, 그 예외에는
     * 비밀번호가 든 인증 요청이 붙어 있을 수 있어 쓰지 않는다.
     */
    private void loginFailed(HttpServletRequest request, HttpServletResponse response, AuthenticationException e)
            throws IOException {
        var outage = e instanceof InternalAuthenticationServiceException;
        redirect.sendRedirect(request, response, AccountPages.LOGIN + (outage ? "?unavailable" : "?error"));
    }

    /** 여기까지 오는 거절은 CSRF뿐이다. 화면은 다시 열게 하고, API는 session이 있을 때만 403이다. */
    private void denied(HttpServletRequest request, HttpServletResponse response, AccessDeniedException e)
            throws IOException {
        var path = request.getRequestURI();
        if (e instanceof CsrfException && (path.equals(AccountPages.LOGIN) || path.equals(AccountPages.SIGNUP))) {
            redirect.sendRedirect(request, response, path + "?expired");
        } else if (SecurityContextHolder.getContext().getAuthentication() == null) {
            unauthenticated(response);
        } else {
            write(response, ErrorCode.ACCESS_DENIED, "CSRF 토큰이 없거나 맞지 않는다");
        }
    }

    private void unauthenticated(HttpServletResponse response) throws IOException {
        write(response, ErrorCode.UNAUTHENTICATED, "로그인이 필요하다");
    }

    private void write(HttpServletResponse response, ErrorCode code, String detail) throws IOException {
        response.setStatus(code.status());
        response.setContentType(ApiError.MEDIA_TYPE);
        json.writeValue(response.getOutputStream(), ApiError.of(code, detail, traceIds.current().orElse(null)));
    }
}
