package io.agentiam.auth.account;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/** 이메일의 정규화. 앞뒤 공백을 떼고 소문자로 바꾼다. */
final class Email {

    static final int MAX_LENGTH = 254;

    /**
     * ASCII만 받는다. 그 밖의 문자는 소문자로 바꾼 결과가 Java와 PostgreSQL에서 다르거나 다른 문자와 겹칠 수 있어,
     * 같은 이메일인지 정할 수 없다.
     */
    private static final Pattern FORMAT =
            Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]++@[A-Za-z0-9-]++(?:\\.[A-Za-z0-9-]++)++");

    private Email() {
    }

    /** @return 이메일의 형식이 아니면 비어 있다 */
    static Optional<String> normalize(String input) {
        var email = input.strip();
        // 소문자로 바꾸기 전에 확인한다. 켈빈 기호(K)처럼 바꾸면 ASCII가 되는 문자가 있다.
        return email.length() <= MAX_LENGTH && FORMAT.matcher(email).matches()
                ? Optional.of(email.toLowerCase(Locale.ROOT)) : Optional.empty();
    }
}
