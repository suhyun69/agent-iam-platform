package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.LoginSessions;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 정지 전의 session으로 연결 화면을 열면 session을 없애고 로그인하지 않은 요청으로 넘긴다(R13). 동의의 답은
 * {@link ConsentDecision}이 계정을 잠그고 확인한다.
 *
 * <p>bean으로 만들지 않는다. 모든 경로의 서블릿 필터로 등록된다.
 */
class StaleLoginFilter extends OncePerRequestFilter {

    private final LoginSessions logins;
    private final RequestMatcher pages;

    StaleLoginFilter(LoginSessions logins, RequestMatcher pages) {
        this.logins = logins;
        this.pages = pages;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !pages.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var login = SecurityContextHolder.getContext().getAuthentication();
        if (login != null && !logins.accepts(login)) {
            var session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }
            SecurityContextHolder.clearContext();
        }
        chain.doFilter(request, response);
    }
}
