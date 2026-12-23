package io.agentiam.auth.account;

import java.nio.charset.StandardCharsets;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

/** 회원 비밀번호의 길이와 hash. */
final class Passwords {

    /** 비밀번호만으로 로그인하므로 NIST SP 800-63B-4의 단일 요소 최소 길이를 따른다. 글자 수로 센다. */
    static final int MIN_CHARACTERS = 15;

    /** bcrypt는 72바이트까지만 쓴다. 뒤를 조용히 버리지 않고 가입할 때 거절한다. UTF-8 바이트로 센다. */
    static final int MAX_BYTES = 72;

    /**
     * 지금은 bcrypt다. 저장한 값 앞에 방식이 적혀 있어 나중에 바꿀 수 있다. bean으로 만들면 OAuth client의 secret
     * 검증에도 쓰이므로 여기에만 둔다.
     */
    static final PasswordEncoder ENCODER = PasswordEncoderFactories.createDelegatingPasswordEncoder();

    private Passwords() {
    }

    static boolean tooShort(String password) {
        return password.codePointCount(0, password.length()) < MIN_CHARACTERS;
    }

    static boolean tooLong(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES;
    }
}
