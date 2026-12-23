package io.agentiam.auth.account;

import io.agentiam.api.ErrorCode;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 관리 API를 부를 때마다 계정이 ACTIVE인지 DB에서 확인한다. 아니면 session을 없앤다. 로그인을 확인한 뒤에 와야 한다.
 *
 * <p>bean으로 만들지 않는다. 모든 경로의 서블릿 필터로 등록된다.
 */
class ActiveAccountFilter extends OncePerRequestFilter {

    interface ErrorWriter {

        void write(HttpServletResponse response, ErrorCode code, String detail) throws IOException;
    }

    private static final Logger log = LoggerFactory.getLogger(ActiveAccountFilter.class);
    private static final RequestMatcher MANAGEMENT =
            PathPatternRequestMatcher.withDefaults().matcher(AccountSecurityConfiguration.MANAGEMENT);

    private final Accounts accounts;
    private final ErrorWriter errors;

    ActiveAccountFilter(Accounts accounts, ErrorWriter errors) {
        this.accounts = accounts;
        this.errors = errors;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !MANAGEMENT.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean active;
        try {
            active = accounts.isActive(
                    UUID.fromString(SecurityContextHolder.getContext().getAuthentication().getName()));
        } catch (DataAccessException e) {
            log.error("계정 상태를 확인하지 못했다", e);
            errors.write(response, ErrorCode.INTERNAL_ERROR, "요청을 처리하지 못했다");
            return;
        }
        if (active) {
            chain.doFilter(request, response);
            return;
        }
        var session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        errors.write(response, ErrorCode.UNAUTHENTICATED, "로그인이 필요하다");
    }
}
