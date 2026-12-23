package io.agentiam.auth.contract;

import io.agentiam.tla.TlaVariable;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * 로그인한 회원으로 받아들일 session. 계정이 ACTIVE이고, 로그인한 뒤에 정지된 적이 없어야 한다(R13).
 *
 * <p>로그인할 때의 세대를 {@link Authentication}의 authority로 함께 저장한다. 세대가 없으면 받아들이지 않는다.
 */
public interface LoginSessions {

    String GENERATION = "LOGIN_GENERATION_";

    /** 지금 받아들일 수 있는지 읽는다. 바로 뒤에 정지될 수 있다. */
    boolean accepts(Authentication login);

    /** {@link #accepts}와 같지만 계정 행을 잠근다. 부른 쪽의 트랜잭션이 끝날 때까지 정지가 기다린다. */
    boolean lockIfAccepted(Authentication login);

    static GrantedAuthority generation(int generation) {
        return new SimpleGrantedAuthority(GENERATION + generation);
    }

    /** 이 로그인의 세대만. 로그인을 다른 곳에 옮겨 저장할 때 쓴다. */
    @TlaVariable("R13.login")
    static List<GrantedAuthority> generationOf(Authentication login) {
        return login.getAuthorities().stream()
                .filter(each -> each.getAuthority() != null && each.getAuthority().startsWith(GENERATION))
                .map(GrantedAuthority.class::cast).toList();
    }
}
